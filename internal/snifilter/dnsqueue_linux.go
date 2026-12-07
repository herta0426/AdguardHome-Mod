//go:build linux

package snifilter

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/querylog"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/florianl/go-nfqueue/v2"
	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

const (
	// dnsIPv4HeaderLen is the length of the minimal IPv4 header, see RFC 791.
	dnsIPv4HeaderLen = 20

	// dnsIPv6HeaderLen is the length of the IPv6 header, see RFC 8200.
	dnsIPv6HeaderLen = 40

	// dnsUDPHeaderLen is the length of the UDP header, see RFC 768.
	dnsUDPHeaderLen = 8

	// dnsTCPLenPrefix is the length of the two-byte message length that
	// precedes every DNS message transferred over TCP, see RFC 1035.
	dnsTCPLenPrefix = 2

	// tcpFlagPSH is the push control bit of the response segment.  The rest
	// of the bits come from snifilter.go.  See RFC 9293.
	tcpFlagPSH = 0x08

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

	// tcp is the information needed to answer the query over TCP.  It's nil
	// for a query that arrived over UDP.
	tcp *dnsTCPMeta
}

// dnsTCPMeta is the part of the TCP header that the answer depends on.
type dnsTCPMeta struct {
	// seq is the sequence number of the segment that carried the query.
	seq uint32

	// ack is the acknowledgement number of that segment, which is the first
	// byte the client expects from the server.
	ack uint32

	// payloadLen is the number of the bytes of that segment the response
	// acknowledges.
	payloadLen int
}

// parseDNSQuery parses pkt, a UDP datagram or, for IPv6 only, a TCP segment
// that carries a DNS query.  ok is false if pkt is anything else, including a
// DNS response.  IPv4 TCP is left alone, because the operator's rules take the
// IPv4 queries over with a redirect.
func parseDNSQuery(pkt []byte) (q *dnsQuery, ok bool) {
	if len(pkt) < dnsIPv4HeaderLen+dnsUDPHeaderLen {
		return nil, false
	}

	var (
		udp      []byte
		src, dst netip.Addr
		hdrLen   int
	)

	switch pkt[0] >> 4 {
	case 4:
		hdrLen = int(pkt[0]&0x0f) * 4
		if hdrLen < dnsIPv4HeaderLen || len(pkt) < hdrLen+dnsUDPHeaderLen {
			return nil, false
		}

		if pkt[9] != unix.IPPROTO_UDP {
			return nil, false
		}

		// A non-first fragment carries no UDP header.
		if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return nil, false
		}

		udp = pkt[hdrLen:]
		src = netip.AddrFrom4([4]byte(pkt[12:16]))
		dst = netip.AddrFrom4([4]byte(pkt[16:20]))
	case 6:
		hdrLen = dnsIPv6HeaderLen
		if len(pkt) < hdrLen+dnsUDPHeaderLen {
			return nil, false
		}

		src = netip.AddrFrom16([16]byte(pkt[8:24]))
		dst = netip.AddrFrom16([16]byte(pkt[24:40]))

		switch pkt[6] {
		case unix.IPPROTO_TCP:
			return parseDNSQueryTCP6(pkt, src, dst)
		case unix.IPPROTO_UDP:
			// Go on below.
		default:
			return nil, false
		}

		udp = pkt[hdrLen:]
	default:
		return nil, false
	}

	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if length < dnsUDPHeaderLen || len(udp) < length {
		return nil, false
	}

	msg := &dns.Msg{}
	err := msg.Unpack(udp[dnsUDPHeaderLen:length])
	if err != nil || msg.Response || len(msg.Question) != 1 {
		return nil, false
	}

	return &dnsQuery{
		client: netip.AddrPortFrom(src, binary.BigEndian.Uint16(udp[0:2])),
		server: netip.AddrPortFrom(dst, binary.BigEndian.Uint16(udp[2:4])),
		msg:    msg,
	}, true
}

// parseDNSQueryTCP6 parses pkt, an IPv6 TCP segment that carries a whole DNS
// query.  A segment without a payload, a handshake segment, and a query split
// over several segments all return ok == false, so that they reach the server
// untouched and are never answered out of context.
func parseDNSQueryTCP6(pkt []byte, src, dst netip.Addr) (q *dnsQuery, ok bool) {
	if len(pkt) < dnsIPv6HeaderLen+tcpHeaderLen {
		return nil, false
	}

	segLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if segLen == 0 || len(pkt) < dnsIPv6HeaderLen+segLen {
		// No payload, or the kernel copied less than the whole segment, which
		// makes the message length prefix unreliable.
		return nil, false
	}

	tcp := pkt[dnsIPv6HeaderLen : dnsIPv6HeaderLen+segLen]
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < tcpHeaderLen || len(tcp) < dataOff+dnsTCPLenPrefix {
		return nil, false
	}

	payload := tcp[dataOff:]
	msgLen := int(binary.BigEndian.Uint16(payload[:dnsTCPLenPrefix]))
	payload = payload[dnsTCPLenPrefix:]
	if msgLen == 0 || len(payload) < msgLen {
		return nil, false
	}

	msg := &dns.Msg{}
	err := msg.Unpack(payload[:msgLen])
	if err != nil || msg.Response || len(msg.Question) != 1 {
		return nil, false
	}

	return &dnsQuery{
		client: netip.AddrPortFrom(src, binary.BigEndian.Uint16(tcp[0:2])),
		server: netip.AddrPortFrom(dst, binary.BigEndian.Uint16(tcp[2:4])),
		msg:    msg,
		tcp: &dnsTCPMeta{
			seq:        binary.BigEndian.Uint32(tcp[4:8]),
			ack:        binary.BigEndian.Uint32(tcp[8:12]),
			payloadLen: len(tcp) - dataOff,
		},
	}, true
}

// blockResponder builds the response to a query whose name matches the
// filtering rules.  It's implemented by *dnsforward.Server, so that the answer
// is the same one the DNS server itself would send, blocking mode and all.
type blockResponder interface {
	NewMsgBlocked(ctx context.Context, req *dns.Msg, res *filtering.Result) (resp *dns.Msg)
}

// blockedMessage returns the response of the DNS server for the blocking mode
// currently in effect, or nil if it cannot be built.
func (q *DNSQueue) blockedMessage(query *dnsQuery, res *filtering.Result) (resp *dns.Msg) {
	if q.responder == nil {
		return nil
	}

	return q.responder.NewMsgBlocked(q.ctx, query.msg, res)
}

// packResponse returns the packet that carries resp to the client that sent
// query.  It's the IPv4 or IPv6 datagram, or the TCP segment when the query
// arrived over TCP.
func packResponse(query *dnsQuery, resp *dns.Msg) (pkt []byte) {
	data, err := resp.Pack()
	if err != nil {
		return nil
	}

	if query.tcp != nil {
		// The server sends from the sequence number the client already
		// acknowledged and acknowledges the bytes the query occupied, see
		// RFC 9293.
		return buildDNSDatagramTCP6(
			query.server.Addr(),
			query.client.Addr(),
			query.server.Port(),
			query.client.Port(),
			query.tcp.ack,
			query.tcp.seq+uint32(query.tcp.payloadLen),
			data,
		)
	}

	return buildDNSDatagram(
		query.server.Addr(),
		query.client.Addr(),
		query.server.Port(),
		query.client.Port(),
		data,
	)
}

// buildDNSDatagram returns an IPv4 or IPv6 UDP datagram with the given
// endpoints and payload, with the checksum filled in.
func buildDNSDatagram(
	src, dst netip.Addr,
	srcPort, dstPort uint16,
	payload []byte,
) (pkt []byte) {
	if src.Is4() {
		return buildDNSDatagram4(src, dst, srcPort, dstPort, payload)
	}

	return buildDNSDatagram6(src, dst, srcPort, dstPort, payload)
}

// buildDNSDatagram4 returns an IPv4 UDP datagram with the given endpoints and
// payload, with the checksum filled in.  src and dst must be IPv4 addresses.
func buildDNSDatagram4(
	src, dst netip.Addr,
	srcPort, dstPort uint16,
	payload []byte,
) (pkt []byte) {
	src4, dst4 := src.As4(), dst.As4()

	udpLen := dnsUDPHeaderLen + len(payload)
	pkt = make([]byte, 0, dnsIPv4HeaderLen+udpLen)

	// Version, IHL, DSCP, and ECN.
	pkt = append(pkt, 0x45, 0)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(dnsIPv4HeaderLen+udpLen))
	// Identification.
	pkt = binary.BigEndian.AppendUint16(pkt, 0)
	// The don't-fragment flag.
	pkt = binary.BigEndian.AppendUint16(pkt, 0x4000)
	// TTL and the protocol.
	pkt = append(pkt, 64, unix.IPPROTO_UDP)
	// The header checksum, which is filled in below.
	pkt = binary.BigEndian.AppendUint16(pkt, 0)
	pkt = append(pkt, src4[:]...)
	pkt = append(pkt, dst4[:]...)

	ipHeader := pkt[len(pkt)-dnsIPv4HeaderLen:]
	ipCS := newChecksummer()
	ipCS.add(ipHeader)
	binary.BigEndian.PutUint16(ipHeader[10:12], ipCS.value())

	udpStart := len(pkt)
	pkt = binary.BigEndian.AppendUint16(pkt, srcPort)
	pkt = binary.BigEndian.AppendUint16(pkt, dstPort)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(udpLen))
	// The checksum, filled in below.
	pkt = binary.BigEndian.AppendUint16(pkt, 0)
	pkt = append(pkt, payload...)

	udp := pkt[udpStart:]
	cs := newChecksummer()
	cs.add(src4[:])
	cs.add(dst4[:])
	// The zero field and the protocol, see RFC 768.
	cs.add([]byte{0, unix.IPPROTO_UDP})
	cs.add([]byte{byte(udpLen >> 8), byte(udpLen)})
	cs.add(udp)

	sum := cs.value()
	if sum == 0 {
		// Zero means "no checksum", see RFC 768.
		sum = 0xffff
	}

	binary.BigEndian.PutUint16(udp[6:8], sum)

	return pkt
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
	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(udpLen))
	cs.add(length)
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

// buildDNSDatagramTCP6 returns the IPv6 TCP segment with the given sequence
// and acknowledgement numbers that carries the length-prefixed DNS message,
// see RFC 1035 section 4.2.2.  src and dst must be IPv6 addresses.
func buildDNSDatagramTCP6(
	src, dst netip.Addr,
	srcPort, dstPort uint16,
	seq, ack uint32,
	msg []byte,
) (pkt []byte) {
	src16, dst16 := src.As16(), dst.As16()

	payloadLen := dnsTCPLenPrefix + len(msg)
	tcpLen := tcpHeaderLen + payloadLen
	pkt = make([]byte, 0, dnsIPv6HeaderLen+tcpLen)
	pkt = appendIPv6HeaderProto(pkt, src16[:], dst16[:], unix.IPPROTO_TCP, tcpLen)

	tcpStart := len(pkt)
	pkt = binary.BigEndian.AppendUint16(pkt, srcPort)
	pkt = binary.BigEndian.AppendUint16(pkt, dstPort)
	pkt = binary.BigEndian.AppendUint32(pkt, seq)
	pkt = binary.BigEndian.AppendUint32(pkt, ack)
	// The data offset of five 32-bit words, no reserved bits, and the flags.
	pkt = append(pkt, byte(tcpHeaderLen/4)<<4, tcpFlagPSH|tcpFlagACK)
	pkt = binary.BigEndian.AppendUint16(pkt, 0xffff)
	// The checksum, filled in below, and the urgent pointer.
	pkt = binary.BigEndian.AppendUint16(pkt, 0)
	pkt = binary.BigEndian.AppendUint16(pkt, 0)
	// The two-byte message length that precedes the message itself.
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(msg)))
	pkt = append(pkt, msg...)

	header := pkt[tcpStart:]

	// The upper-layer packet length of the pseudo header, see RFC 8200.
	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(tcpLen))

	cs := newChecksummer()
	cs.add(src16[:])
	cs.add(dst16[:])
	cs.add(length)
	cs.add([]byte{0, 0, 0, unix.IPPROTO_TCP})
	cs.add(header)

	sum := cs.value()
	if sum == 0 {
		// Zero means "no checksum", which TCP does not allow.
		sum = 0xffff
	}

	binary.BigEndian.PutUint16(header[16:18], sum)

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

	// raw4 is the raw socket used to inject the IPv4 responses.  It's -1 when
	// the socket could not be opened.  It's protected by mu.
	raw4 int

	// raw6 is the raw socket used to inject the responses.  It's -1 when the
	// socket could not be opened.  It's protected by mu.
	raw6 int

	// responder builds the response to a blocked query.  It's never nil for a
	// queue created by [NewDNSQueue].
	responder blockResponder

	// qlog records the blocked queries.  It may be nil.
	qlog querylog.QueryLog

	// stats counts the blocked queries.  It's optional.
	stats stats.Interface

	// stripECH tells if an HTTPS query must be answered empty, so that the
	// client never receives the ech parameter.
	stripECH bool

	// ctx is the context the queue was started with.  It's used to build the
	// responses, so it's never nil while the queue runs.
	ctx context.Context

	// nf is the netfilter queue.  It's protected by mu.
	nf *nfqueue.Nfqueue

	mu       sync.Mutex
	queueNum uint16
}

// DNSQueueConfig are the dependencies of [DNSQueue].  Logger, Filter, and
// Responder must not be nil; QueryLog and Stats are optional.
type DNSQueueConfig struct {
	// Logger is used for the queue messages.
	Logger *slog.Logger

	// Filter is the filtering engine the queries are checked against.
	Filter *filtering.DNSFilter

	// Responder builds the response of the DNS server for a blocked query.
	Responder blockResponder

	// QueryLog records the blocked queries.  It's optional.
	QueryLog querylog.QueryLog

	// Stats counts the blocked queries.  It's optional.
	Stats stats.Interface

	// StripECH tells if the ech parameter must be kept away from the client.
	// A response never passes through this queue, so an HTTPS query is
	// answered empty instead of being let through to fetch it.
	StripECH bool

	// QueueNum is the netfilter queue number.
	QueueNum uint16
}

// NewDNSQueue returns a new queue that answers the blocked DNS queries with the
// response of the DNS server and records them.  conf must not be nil.
func NewDNSQueue(conf *DNSQueueConfig) (q *DNSQueue) {
	return &DNSQueue{
		logger:    conf.Logger,
		filter:    conf.Filter,
		responder: conf.Responder,
		qlog:      conf.QueryLog,
		stats:     conf.Stats,
		stripECH:  conf.StripECH,
		raw4:      -1,
		raw6:      -1,
		queueNum:  conf.QueueNum,
	}
}

// Start opens the raw socket and the netfilter queue.  ctx must be canceled to
// stop processing.
func (q *DNSQueue) Start(ctx context.Context) (err error) {
	raw4, err4 := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	raw6, err6 := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err4 != nil && err6 != nil {
		return fmt.Errorf("opening the raw sockets: v4: %w, v6: %w", err4, err6)
	}

	q.mu.Lock()
	if err4 == nil {
		q.raw4 = raw4
	}
	if err6 == nil {
		q.raw6 = raw6
	}
	q.mu.Unlock()

	if err4 != nil {
		q.logger.DebugContext(ctx, "opening the raw ipv4 socket", slogutil.KeyError, err4)
	}

	if err6 != nil {
		q.logger.DebugContext(ctx, "opening the raw ipv6 socket", slogutil.KeyError, err6)
	}

	conf := &nfqueue.Config{
		NfQueue:      q.queueNum,
		MaxPacketLen: dnsQueueCopyRange,
		MaxQueueLen:  maxQueueLen,
		Copymode:     nfqueue.NfQnlCopyPacket,
		// The kernel does not route by the family of the queue anymore, so
		// the packets of both families arrive into the same queue.
		AfFamily:     unix.AF_UNSPEC,
		ReadTimeout:  queueReadTimeout,
		WriteTimeout: queueWriteTimeout,
	}

	nf, err := nfqueue.Open(conf)
	if err != nil {
		q.closeRaw()

		return fmt.Errorf("opening the dns queue: %w", err)
	}

	tuneQueue(ctx, q.logger, nf)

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
	q.ctx = ctx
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

// closeRaw closes the raw sockets if they are open.
func (q *DNSQueue) closeRaw() {
	q.mu.Lock()
	defer q.mu.Unlock()

	for _, fd := range []*int{&q.raw4, &q.raw6} {
		if *fd >= 0 {
			closeErr := unix.Close(*fd)
			if closeErr != nil {
				q.logger.Debug("closing the raw socket", slogutil.KeyError, closeErr)
			}

			*fd = -1
		}
	}
}

// handlePacket answers a packet from the queue.
func (q *DNSQueue) handlePacket(nf verdictSetter, a nfqueue.Attribute) (ret int) {
	if a.PacketID == nil || a.Payload == nil {
		return 0
	}

	verdict := nfqueue.NfAccept

	query, ok := parseDNSQuery(*a.Payload)
	if ok {
		if res := q.filterResult(query); res != nil {
			verdict = q.drop(query, res, true)
		} else if q.hidesECH(query) {
			verdict = q.drop(query, &filtering.Result{
				IsFiltered: true,
				Reason:     filtering.FilteredBlockList,
			}, false)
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

		// A verdict the kernel does not take in time is a lost packet, not a
		// reason to stop serving the whole queue: the packets then pile up
		// unanswered and every DNS query of the host times out.  Keep
		// receiving, and let the kernel deal with the one that was missed.
		return 0
	}

	return 0
}

// hidesECH returns true if query asks for a record that would carry the ech
// parameter and that parameter must be kept from the client.  The response to
// such a query never goes through this queue, so the only way to strip it here
// is to answer the query empty.
func (q *DNSQueue) hidesECH(query *dnsQuery) (ok bool) {
	if !q.stripECH {
		return false
	}

	switch qt := query.msg.Question[0].Qtype; qt {
	case dns.TypeHTTPS, dns.TypeSVCB:
		return true
	default:
		return false
	}
}

// drop answers the blocked query, records it, and returns the verdict to set.
// countStats tells if the answer counts as a filtered one in the statistics; a
// query withheld for another reason, like the ech parameter, does not.
func (q *DNSQueue) drop(query *dnsQuery, res *filtering.Result, countStats bool) (verdict int) {
	resp := q.blockedMessage(query, res)
	if resp == nil {
		return nfqueue.NfAccept
	}

	pkt := packResponse(query, resp)
	if pkt == nil || !q.send(pkt, query.client.Addr()) {
		return nfqueue.NfAccept
	}

	q.logBlocked(query, resp, res, countStats)

	return nfqueue.NfDrop
}

// logBlocked writes the blocked query into the query log and the statistics,
// so that it shows up in the web interface the same way a query blocked by the
// DNS server does.
func (q *DNSQueue) logBlocked(
	query *dnsQuery,
	resp *dns.Msg,
	res *filtering.Result,
	countStats bool,
) {
	question := query.msg.Question[0]
	clientIP := net.IP(query.client.Addr().AsSlice())

	if q.qlog != nil {
		q.qlog.Add(&querylog.AddParams{
			Question: query.msg,
			Answer:   resp,
			Result:   res,
			ClientIP: clientIP,
		})
	}

	// The ECH answer is withheld, not filtered by a rule, so it must not move
	// the filtered counter of the statistics.
	if q.stats != nil && countStats {
		e := &stats.Entry{
			Domain: aghnet.NormalizeDomain(question.Name),
			Client: clientIP.String(),
			Result: stats.RNotFiltered,
		}

		switch reason := res.Reason; reason {
		case filtering.FilteredBlockList, filtering.FilteredInvalid:
			e.Result = stats.RFiltered
		default:
			// A rule that rewrites or allows the query is not a block, even
			// though it matched the rules.
		}

		q.stats.Update(e)
	}
}

// questionHost returns name as the filtering rules expect it.  A name taken
// from a DNS message ends with a dot, while the rules never contain one, so a
// name that keeps it matches nothing.  The DNS server drops it the same way,
// see (*Server).filterDNSRequest.
func questionHost(name string) (host string) {
	return strings.TrimSuffix(name, ".")
}

// filterResult returns the filtering result of query if its question matches
// the rules, and nil otherwise.
func (q *DNSQueue) filterResult(query *dnsQuery) (res *filtering.Result) {
	question := query.msg.Question[0]

	// Settings carries the filtering flag, but not the protection one, and
	// the rules are only applied while the protection is on, see
	// [filtering.DNSFilter.CheckHostRules].
	setts := q.filter.Settings()
	setts.ProtectionEnabled = true

	host := questionHost(question.Name)

	result, err := q.filter.CheckHostRules(host, question.Qtype, setts)
	if err != nil {
		q.logger.Debug(
			"checking the dns question",
			"host",
			host,
			slogutil.KeyError,
			err,
		)

		return nil
	}

	if !result.IsFiltered {
		return nil
	}

	return &result
}

// send injects pkt towards to and reports whether it was sent.
func (q *DNSQueue) send(pkt []byte, to netip.Addr) (ok bool) {
	q.mu.Lock()
	fd := q.raw6
	if to.Is4() {
		fd = q.raw4
	}
	q.mu.Unlock()

	if fd < 0 {
		return false
	}

	var err error
	if to.Is4() {
		err = unix.Sendto(fd, pkt, 0, &unix.SockaddrInet4{Addr: to.As4()})
	} else {
		err = unix.Sendto(fd, pkt, 0, &unix.SockaddrInet6{Addr: to.As16()})
	}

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