//go:build linux

package snifilter

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/florianl/go-nfqueue/v2"
	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

const (
	// dnsIPv6HeaderLen is the length of the IPv6 header, see RFC 8200.
	dnsIPv6HeaderLen = 40

	// dnsUDPHeaderLen is the length of the UDP header, see RFC 768.
	dnsUDPHeaderLen = 8

	// dnsQueueCopyRange is the number of the bytes of each packet the kernel
	// copies into the userspace.  A DNS query is small, and 512 bytes is the
	// classic UDP payload limit, see RFC 1035.
	dnsQueueCopyRange = 512
)

// dnsQuery is a DNS query taken from the netfilter queue.
type dnsQuery struct {
	// client and server are the endpoints of the intercepted datagram.  The
	// response goes from server to client.
	client, server netip.AddrPort

	// msg is the unpacked DNS message.
	msg *dns.Msg
}

// parseDNSQuery parses pkt, an IPv6 UDP datagram that carries a DNS query.  ok
// is false if pkt is anything else, including a DNS response.
func parseDNSQuery(pkt []byte) (q *dnsQuery, ok bool) {
	if len(pkt) < dnsIPv6HeaderLen+dnsUDPHeaderLen {
		return nil, false
	}

	if pkt[0]>>4 != 6 || pkt[6] != unix.IPPROTO_UDP {
		return nil, false
	}

	udp := pkt[dnsIPv6HeaderLen:]
	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if length < dnsUDPHeaderLen || dnsIPv6HeaderLen+length > len(pkt) {
		return nil, false
	}

	msg := &dns.Msg{}
	err := msg.Unpack(udp[dnsUDPHeaderLen:length])
	if err != nil || msg.Response || len(msg.Question) != 1 {
		return nil, false
	}

	src := netip.AddrFrom16([16]byte(pkt[8:24]))
	dst := netip.AddrFrom16([16]byte(pkt[24:40]))

	return &dnsQuery{
		client: netip.AddrPortFrom(src, binary.BigEndian.Uint16(udp[0:2])),
		server: netip.AddrPortFrom(dst, binary.BigEndian.Uint16(udp[2:4])),
		msg:    msg,
	}, true
}

// nodataResponse returns the IPv6 UDP datagram that answers q with an empty
// successful response, or nil if the message cannot be built.
func nodataResponse(q *dnsQuery) (pkt []byte) {
	resp := (&dns.Msg{}).SetReply(q.msg)
	resp.Rcode = dns.RcodeSuccess
	resp.Answer = nil
	resp.Ns = nil
	resp.Extra = nil

	data, err := resp.Pack()
	if err != nil {
		return nil
	}

	return buildDNSDatagram6(q.server.Addr(), q.client.Addr(), q.server.Port(), q.client.Port(), data)
}

// buildDNSDatagram6 returns an IPv6 UDP datagram with the given endpoints and
// payload, with the checksum filled in.  src and dst must be IPv6 addresses.
func buildDNSDatagram6(
	src, dst netip.Addr,
	srcPort, dstPort uint16,
	payload []byte,
) (pkt []byte) {
	src16, dst16 := src.As16(), dst.As16()

	udpLen := dnsUDPHeaderLen + len(payload)
	pkt = make([]byte, 0, dnsIPv6HeaderLen+udpLen)
	pkt = appendIPv6HeaderProto(pkt, src16[:], dst16[:], unix.IPPROTO_UDP, udpLen)

	udpStart := len(pkt)
	pkt = binary.BigEndian.AppendUint16(pkt, srcPort)
	pkt = binary.BigEndian.AppendUint16(pkt, dstPort)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(udpLen))
	// The checksum, filled in below.
	pkt = binary.BigEndian.AppendUint16(pkt, 0)
	pkt = append(pkt, payload...)

	header := pkt[udpStart:]
	cs := newChecksummer()
	cs.add(src16[:])
	cs.add(dst16[:])
	// The upper-layer packet length, see RFC 8200.
	cs.add([]byte{0, 0, 0, uint8(udpLen)})
	cs.add([]byte{0, 0, 0, unix.IPPROTO_UDP})
	cs.add(header)

	sum := cs.value()
	if sum == 0 {
		// Zero means "no checksum", which IPv6 does not allow, see RFC 8200.
		sum = 0xffff
	}

	binary.BigEndian.PutUint16(header[6:8], sum)

	return pkt
}

// appendIPv6HeaderProto appends an IPv6 header with the given next header and
// payload length to b and returns the result.
func appendIPv6HeaderProto(b, src, dst []byte, proto uint8, payloadLen int) []byte {
	// Version, traffic class, and flow label.
	b = append(b, 0x60, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(payloadLen))
	b = append(b, proto, 64)
	b = append(b, src...)
	b = append(b, dst...)

	return b
}

// DNSQueue intercepts the IPv6 DNS queries of the host and answers the ones
// whose name matches the filtering rules with an empty response, so that the
// query never reaches the upstream server.  A query that cannot be parsed or
// answered is accepted, so a bug here never takes DNS down.
//
// The queue itself is created by the operator's netfilter rules, see the
// sni_filter documentation; AdGuard Home only reads from it.
type DNSQueue struct {
	logger *slog.Logger
	filter *filtering.DNSFilter

	// raw6 is the raw socket used to inject the responses.  It's -1 when the
	// socket could not be opened.  It's protected by mu.
	raw6 int

	// nf is the netfilter queue.  It's protected by mu.
	nf *nfqueue.Nfqueue

	mu       sync.Mutex
	queueNum uint16
}

// NewDNSQueue returns a new queue that answers the blocked IPv6 DNS queries
// with an empty response.  l and f must not be nil.
func NewDNSQueue(l *slog.Logger, f *filtering.DNSFilter, queueNum uint16) (q *DNSQueue) {
	return &DNSQueue{
		logger:   l,
		filter:   f,
		raw6:     -1,
		queueNum: queueNum,
	}
}

// Start opens the raw socket and the netfilter queue.  ctx must be canceled to
// stop processing.
func (q *DNSQueue) Start(ctx context.Context) (err error) {
	raw6, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return fmt.Errorf("opening the raw ipv6 socket: %w", err)
	}

	q.mu.Lock()
	q.raw6 = raw6
	q.mu.Unlock()

	conf := &nfqueue.Config{
		NfQueue:      q.queueNum,
		MaxPacketLen: dnsQueueCopyRange,
		MaxQueueLen:  maxQueueLen,
		Copymode:     nfqueue.NfQnlCopyPacket,
		AfFamily:     unix.AF_INET6,
		ReadTimeout:  queueReadTimeout,
		WriteTimeout: queueWriteTimeout,
	}

	nf, err := nfqueue.Open(conf)
	if err != nil {
		q.closeRaw()

		return fmt.Errorf("opening the dns queue: %w", err)
	}

	err = nf.RegisterWithErrorFunc(ctx, func(a nfqueue.Attribute) (ret int) {
		return q.handlePacket(nf, a)
	}, func(recvErr error) (ret int) {
		if isRecoverableQueueError(recvErr) {
			return 0
		}

		if ctx.Err() != nil {
			return 1
		}

		q.logger.WarnContext(
			ctx,
			"receiving from the dns nfqueue",
			"queue_num",
			q.queueNum,
			slogutil.KeyError,
			recvErr,
		)

		return 1
	})
	if err != nil {
		closeErr := nf.Close()
		if closeErr != nil {
			q.logger.Debug("closing the dns queue", slogutil.KeyError, closeErr)
		}
		q.closeRaw()

		return fmt.Errorf("registering the dns queue: %w", err)
	}

	q.mu.Lock()
	q.nf = nf
	q.mu.Unlock()

	q.logger.InfoContext(ctx, "dns queue started", "queue_num", q.queueNum)

	return nil
}

// Shutdown closes the queue and the raw socket.
func (q *DNSQueue) Shutdown() {
	q.mu.Lock()
	nf := q.nf
	q.nf = nil
	q.mu.Unlock()

	if nf != nil {
		closeErr := nf.Close()
		if closeErr != nil {
			q.logger.Debug("closing the dns queue", slogutil.KeyError, closeErr)
		}
	}

	q.closeRaw()
}

// closeRaw closes the raw socket if it's open.
func (q *DNSQueue) closeRaw() {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.raw6 >= 0 {
		closeErr := unix.Close(q.raw6)
		if closeErr != nil {
			q.logger.Debug("closing the raw ipv6 socket", slogutil.KeyError, closeErr)
		}

		q.raw6 = -1
	}
}

// handlePacket answers a packet from the queue.
func (q *DNSQueue) handlePacket(nf verdictSetter, a nfqueue.Attribute) (ret int) {
	if a.PacketID == nil || a.Payload == nil {
		return 0
	}

	verdict := nfqueue.NfAccept

	query, ok := parseDNSQuery(*a.Payload)
	if ok && q.isBlocked(query) {
		if pkt := nodataResponse(query); pkt != nil && q.send(pkt, query.client.Addr()) {
			verdict = nfqueue.NfDrop
		}
	}

	setErr := nf.SetVerdict(*a.PacketID, verdict)
	if setErr != nil {
		q.logger.Warn(
			"setting the dns verdict",
			"queue_num",
			q.queueNum,
			slogutil.KeyError,
			setErr,
		)

		return 1
	}

	return 0
}

// isBlocked returns true if the question of query matches the filtering rules.
func (q *DNSQueue) isBlocked(query *dnsQuery) (blocked bool) {
	question := query.msg.Question[0]

	res, err := q.filter.CheckHostRules(question.Name, question.Qtype, q.filter.Settings())
	if err != nil {
		q.logger.Debug(
			"checking the dns question",
			"host",
			question.Name,
			slogutil.KeyError,
			err,
		)

		return false
	}

	return res.IsFiltered
}

// send injects pkt towards to and reports whether it was sent.
func (q *DNSQueue) send(pkt []byte, to netip.Addr) (ok bool) {
	addr := to.As16()

	q.mu.Lock()
	raw6 := q.raw6
	q.mu.Unlock()

	if raw6 < 0 {
		return false
	}

	err := unix.Sendto(raw6, pkt, 0, &unix.SockaddrInet6{Addr: addr})
	if err != nil {
		q.logger.Debug(
			"injecting the dns response",
			"dst",
			to.String(),
			slogutil.KeyError,
			err,
		)

		return false
	}

	return true
}
