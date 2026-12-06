//go:build linux

package snifilter

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/florianl/go-nfqueue/v2"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// testClientACK is the acknowledgement number of the segments the tests build,
// so that a wrong sequence number in the response is caught.
const testClientACK uint32 = 0x55667788

// testResponder builds an empty response the way the DNS server does it.
type testResponder struct{}

// NewMsgBlocked implements the [blockResponder] interface.
func (testResponder) NewMsgBlocked(
	_ context.Context,
	req *dns.Msg,
	_ *filtering.Result,
) (resp *dns.Msg) {
	resp = (&dns.Msg{}).SetReply(req)
	resp.Rcode = dns.RcodeSuccess
	resp.Answer = nil
	resp.Ns = nil
	resp.Extra = nil

	return resp
}

// newTestQueue returns a queue that answers through testResponder.
func newTestQueue() (q *DNSQueue) {
	return &DNSQueue{
		responder: testResponder{},
		ctx:       context.Background(),
		raw4:      -1,
		raw6:      -1,
	}
}

// buildTestQuery returns the raw UDP datagram of a query for host, built for
// the family of client and server.
func buildTestQuery(
	t *testing.T,
	host string,
	qtype uint16,
	client, server netip.AddrPort,
) (pkt []byte) {
	t.Helper()

	msg := &dns.Msg{}
	msg.SetQuestion(dns.Fqdn(host), qtype)

	data, err := msg.Pack()
	require.NoError(t, err)

	return buildDNSDatagram(client.Addr(), server.Addr(), client.Port(), server.Port(), data)
}

func TestParseDNSQuery(t *testing.T) {
	t.Parallel()

	v6Client := netip.MustParseAddrPort("[2001:db8::1]:5353")
	v6Server := netip.MustParseAddrPort("[2001:db8::53]:53")
	v4Client := netip.MustParseAddrPort("192.0.2.10:5353")
	v4Server := netip.MustParseAddrPort("192.0.2.53:53")

	testCases := []struct {
		client netip.AddrPort
		server netip.AddrPort
	}{{
		client: v6Client,
		server: v6Server,
	}, {
		client: v4Client,
		server: v4Server,
	}}

	for _, tc := range testCases {
		pkt := buildTestQuery(t, "example.org", dns.TypeA, tc.client, tc.server)

		query, ok := parseDNSQuery(pkt)
		require.True(t, ok)
		assert.Equal(t, tc.client, query.client)
		assert.Equal(t, tc.server, query.server)
		require.Len(t, query.msg.Question, 1)
		assert.Equal(t, "example.org.", query.msg.Question[0].Name)
	}

	pkt := buildTestQuery(t, "example.org", dns.TypeA, v6Client, v6Server)

	testCases2 := []struct {
		name string
		pkt  []byte
	}{{
		name: "empty",
		pkt:  nil,
	}, {
		name: "short",
		pkt:  pkt[:dnsIPv6HeaderLen+dnsUDPHeaderLen-1],
	}, {
		name: "bad_version",
		pkt:  append([]byte{0x55}, pkt[1:]...),
	}, {
		name: "not_udp",
		pkt:  append(pkt[:6:6], append([]byte{unix.IPPROTO_TCP}, pkt[7:]...)...),
	}}

	for _, tc := range testCases2 {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, ok := parseDNSQuery(tc.pkt)
			assert.False(t, ok)
		})
	}
}

func TestNodataResponse(t *testing.T) {
	t.Parallel()

	v6Client := netip.MustParseAddrPort("[2001:db8::1]:5353")
	v6Server := netip.MustParseAddrPort("[2001:db8::53]:53")
	v4Client := netip.MustParseAddrPort("192.0.2.10:5353")
	v4Server := netip.MustParseAddrPort("192.0.2.53:53")

	t.Run("ipv6", func(t *testing.T) {
		t.Parallel()

		query, ok := parseDNSQuery(buildTestQuery(t, "blocked.example", dns.TypeAAAA, v6Client, v6Server))
		require.True(t, ok)

		resp := packResponse(query, newTestQueue().blockedMessage(query, &filtering.Result{IsFiltered: true}))
		require.NotNil(t, resp)

		assert.Equal(t, byte(6), resp[0]>>4)
		assert.Equal(t, byte(unix.IPPROTO_UDP), resp[6])
		assert.Equal(t, v6Server.Addr().As16(), [16]byte(resp[8:24]))
		assert.Equal(t, v6Client.Addr().As16(), [16]byte(resp[24:40]))

		udp := resp[dnsIPv6HeaderLen:]
		assert.Equal(t, v6Server.Port(), binary.BigEndian.Uint16(udp[0:2]))
		assert.Equal(t, v6Client.Port(), binary.BigEndian.Uint16(udp[2:4]))

		msg := &dns.Msg{}
		require.NoError(t, msg.Unpack(udp[dnsUDPHeaderLen:]))
		assert.True(t, msg.Response)
		assert.Equal(t, dns.RcodeSuccess, msg.Rcode)
		assert.Equal(t, query.msg.Id, msg.Id)
		assert.Empty(t, msg.Answer)
	})

	t.Run("ipv4", func(t *testing.T) {
		t.Parallel()

		query, ok := parseDNSQuery(buildTestQuery(t, "blocked.example", dns.TypeA, v4Client, v4Server))
		require.True(t, ok)

		resp := packResponse(query, newTestQueue().blockedMessage(query, &filtering.Result{IsFiltered: true}))
		require.NotNil(t, resp)

		assert.Equal(t, byte(4), resp[0]>>4)
		assert.Equal(t, byte(unix.IPPROTO_UDP), resp[9])
		assert.Equal(t, v4Server.Addr().As4(), [4]byte(resp[12:16]))
		assert.Equal(t, v4Client.Addr().As4(), [4]byte(resp[16:20]))

		udp := resp[dnsIPv4HeaderLen:]
		assert.Equal(t, v4Server.Port(), binary.BigEndian.Uint16(udp[0:2]))
		assert.Equal(t, v4Client.Port(), binary.BigEndian.Uint16(udp[2:4]))

		msg := &dns.Msg{}
		require.NoError(t, msg.Unpack(udp[dnsUDPHeaderLen:]))
		assert.True(t, msg.Response)
		assert.Empty(t, msg.Answer)
	})
}

func TestBuildDNSDatagramChecksum(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		client netip.AddrPort
		server netip.AddrPort
		ipHdr  int
		udpOff int
		csOff  int
		proto  byte
	}{{
		name:   "ipv6",
		client: netip.MustParseAddrPort("[2001:db8::1]:5353"),
		server: netip.MustParseAddrPort("[2001:db8::53]:53"),
		ipHdr:  dnsIPv6HeaderLen,
		proto:  unix.IPPROTO_UDP,
	}, {
		name:   "ipv4",
		client: netip.MustParseAddrPort("192.0.2.10:5353"),
		server: netip.MustParseAddrPort("192.0.2.53:53"),
		ipHdr:  dnsIPv4HeaderLen,
		proto:  unix.IPPROTO_UDP,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pkt := buildTestQuery(t, "example.com", dns.TypeA, tc.client, tc.server)
			udp := pkt[tc.ipHdr:]

			got := binary.BigEndian.Uint16(udp[6:8])
			require.NotZero(t, got)

			zeroed := make([]byte, len(pkt))
			copy(zeroed, pkt)
			copy(zeroed[tc.ipHdr+6:tc.ipHdr+8], []byte{0, 0})

			var sum uint32
			add := func(b []byte) {
				for i := 0; i+1 < len(b); i += 2 {
					sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
				}

				if len(b)%2 != 0 {
					sum += uint32(b[len(b)-1]) << 8
				}
			}

			if tc.ipHdr == dnsIPv6HeaderLen {
				add(zeroed[8:24])
				add(zeroed[24:40])
			} else {
				add(zeroed[12:16])
				add(zeroed[16:20])
			}

			pseudo := make([]byte, 8)
			binary.BigEndian.PutUint32(pseudo[0:4], uint32(len(udp)))
			pseudo[7] = tc.proto
			add(pseudo)
			add(zeroed[tc.ipHdr:])

			for sum>>16 != 0 {
				sum = (sum & 0xffff) + (sum >> 16)
			}

			assert.Equal(t, uint16(^sum), got)
		})
	}
}

// buildTestTCPQuery6 returns the IPv6 TCP segment with the sequence number seq
// and the acknowledgement number ack that carries the query for host.
func buildTestTCPQuery6(
	t *testing.T,
	host string,
	client, server netip.AddrPort,
	seq, ack uint32,
) (pkt []byte) {
	t.Helper()

	msg := &dns.Msg{}
	msg.SetQuestion(dns.Fqdn(host), dns.TypeAAAA)

	data, err := msg.Pack()
	require.NoError(t, err)

	payloadLen := dnsTCPLenPrefix + len(data)
	tcpLen := tcpHeaderLen + payloadLen

	pkt = make([]byte, 0, dnsIPv6HeaderLen+tcpLen)
	src16, dst16 := client.Addr().As16(), server.Addr().As16()
	pkt = appendIPv6HeaderProto(pkt, src16[:], dst16[:], unix.IPPROTO_TCP, tcpLen)
	pkt = binary.BigEndian.AppendUint16(pkt, client.Port())
	pkt = binary.BigEndian.AppendUint16(pkt, server.Port())
	pkt = binary.BigEndian.AppendUint32(pkt, seq)
	pkt = binary.BigEndian.AppendUint32(pkt, ack)
	pkt = append(pkt, byte(tcpHeaderLen/4)<<4, tcpFlagPSH|tcpFlagACK, 0xff, 0xff, 0, 0, 0, 0)
	// The two-byte message length that precedes the message itself.
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(data)))
	pkt = append(pkt, data...)

	return pkt
}

// tcpPayload returns the payload of the TCP segment in pkt.
func tcpPayload(t *testing.T, pkt []byte) (payload []byte) {
	t.Helper()

	require.Greater(t, len(pkt), dnsIPv6HeaderLen+tcpHeaderLen)

	tcp := pkt[dnsIPv6HeaderLen:]
	dataOff := int(tcp[12]>>4) * 4
	require.GreaterOrEqual(t, len(tcp), dataOff)

	return tcp[dataOff:]
}

func TestParseDNSQueryTCP6(t *testing.T) {
	t.Parallel()

	client := netip.MustParseAddrPort("[2001:db8::1]:5353")
	server := netip.MustParseAddrPort("[2001:db8::53]:53")
	seq := uint32(0x00c0ffee)

	pkt := buildTestTCPQuery6(t, "example.org", client, server, seq, testClientACK)

	query, ok := parseDNSQuery(pkt)
	require.True(t, ok)
	assert.Equal(t, client, query.client)
	assert.Equal(t, server, query.server)
	require.NotNil(t, query.tcp)
	assert.Equal(t, seq, query.tcp.seq)
	assert.Equal(t, testClientACK, query.tcp.ack)
	assert.Equal(t, "example.org.", query.msg.Question[0].Name)

	// A UDP query carries no TCP metadata.
	udp := buildTestQuery(t, "example.org", dns.TypeA, client, server)
	udpQuery, ok := parseDNSQuery(udp)
	require.True(t, ok)
	assert.Nil(t, udpQuery.tcp)
}

func TestParseDNSQueryTCP6Rejects(t *testing.T) {
	t.Parallel()

	client := netip.MustParseAddrPort("[2001:db8::1]:5353")
	server := netip.MustParseAddrPort("[2001:db8::53]:53")

	t.Run("no_payload", func(t *testing.T) {
		t.Parallel()

		// A handshake segment carries no DNS message, so it must reach the
		// server untouched.
		pkt := buildDNSDatagramTCP6(
			client.Addr(),
			server.Addr(),
			client.Port(),
			server.Port(),
			100,
			0,
			nil,
		)

		_, ok := parseDNSQuery(pkt)
		assert.False(t, ok)
	})

	t.Run("truncated_copy", func(t *testing.T) {
		t.Parallel()

		pkt := buildTestTCPQuery6(t, "example.org", client, server, 100, testClientACK)
		pkt = pkt[:len(pkt)-4]

		_, ok := parseDNSQuery(pkt)
		assert.False(t, ok)
	})

	t.Run("response", func(t *testing.T) {
		t.Parallel()

		pkt := buildTestTCPQuery6(t, "example.org", client, server, 100, testClientACK)
		// Flip the QR bit of the DNS message that follows the length prefix.
		tcpPayload(t, pkt)[dnsTCPLenPrefix+2] |= 0x80

		_, ok := parseDNSQuery(pkt)
		assert.False(t, ok)
	})
}

func TestParseDNSQueryIPv4TCPIgnored(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{}
	msg.SetQuestion("example.org.", dns.TypeA)

	data, err := msg.Pack()
	require.NoError(t, err)

	// An IPv4 TCP segment carrying a valid DNS query.  The IPv4 side is taken
	// over by the operator's redirect rules, so the queue must not touch it.
	pkt := make([]byte, 0, dnsIPv4HeaderLen+tcpHeaderLen+dnsTCPLenPrefix+len(data))
	pkt = append(pkt, 0x45, 0, 0, 0, 0, 0, 0x40, 64, unix.IPPROTO_TCP, 0, 0)
	pkt = append(pkt, 192, 0, 2, 10, 192, 0, 2, 53)
	pkt = append(
		pkt,
		0x14, 0xe9, 0, 53,
		0, 0, 0, 1,
		0, 0, 0, 0,
		0x50, tcpFlagPSH|tcpFlagACK, 0xff, 0xff, 0, 0, 0, 0,
	)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(data)))
	pkt = append(pkt, data...)

	_, ok := parseDNSQuery(pkt)
	assert.False(t, ok)
}

func TestNodataResponseTCP(t *testing.T) {
	t.Parallel()

	client := netip.MustParseAddrPort("[2001:db8::1]:5353")
	server := netip.MustParseAddrPort("[2001:db8::53]:53")
	seq := uint32(0x11223344)

	pkt := buildTestTCPQuery6(t, "example.org", client, server, seq, testClientACK)

	query, ok := parseDNSQuery(pkt)
	require.True(t, ok)

	resp := packResponse(query, newTestQueue().blockedMessage(query, &filtering.Result{IsFiltered: true}))
	require.NotNil(t, resp)

	// The response goes from the server to the client over TCP.
	assert.Equal(t, byte(unix.IPPROTO_TCP), resp[6])
	assert.Equal(t, server.Addr().As16(), [16]byte(resp[8:24]))
	assert.Equal(t, client.Addr().As16(), [16]byte(resp[24:40]))

	tcp := resp[dnsIPv6HeaderLen:]
	assert.Equal(t, server.Port(), binary.BigEndian.Uint16(tcp[0:2]))
	assert.Equal(t, client.Port(), binary.BigEndian.Uint16(tcp[2:4]))
	assert.Equal(t, byte(tcpHeaderLen/4)<<4, tcp[12])
	assert.Equal(t, byte(tcpFlagPSH|tcpFlagACK), tcp[13])

	payload := tcpPayload(t, resp)
	msgLen := int(binary.BigEndian.Uint16(payload[:dnsTCPLenPrefix]))
	require.Greater(t, msgLen, 0)
	require.GreaterOrEqual(t, len(payload)-dnsTCPLenPrefix, msgLen)

	msg := &dns.Msg{}
	require.NoError(t, msg.Unpack(payload[dnsTCPLenPrefix : dnsTCPLenPrefix+msgLen]))
	assert.True(t, msg.Response)
	assert.Equal(t, dns.RcodeSuccess, msg.Rcode)
	assert.Empty(t, msg.Answer)
	assert.Equal(t, "example.org.", msg.Question[0].Name)

	// The response starts at the sequence number the client acknowledged and
	// acknowledges the bytes the query occupied.
	queryPayloadLen := uint32(len(tcpPayload(t, pkt)))
	assert.Equal(t, testClientACK, binary.BigEndian.Uint32(tcp[4:8]))
	assert.Equal(t, seq+queryPayloadLen, binary.BigEndian.Uint32(tcp[8:12]))
}
// TestBuildDNSDatagramChecksumLargePayload checks the pseudo header of a
// datagram whose payload does not fit into the low byte of the length, which is
// the case for any blocked response with a full authority section.
func TestBuildDNSDatagramChecksumLargePayload(t *testing.T) {
	t.Parallel()

	payload := make([]byte, 300)
	for i := range payload {
		payload[i] = byte(i)
	}

	testCases := []struct {
		name         string
		src, dst     netip.Addr
		ipHdr, csOff int
	}{{
		name:  "ipv4",
		src:   netip.MustParseAddr("192.0.2.53"),
		dst:   netip.MustParseAddr("192.0.2.10"),
		ipHdr: dnsIPv4HeaderLen,
		csOff: 6,
	}, {
		name:  "ipv6",
		src:   netip.MustParseAddr("2001:db8::53"),
		dst:   netip.MustParseAddr("2001:db8::1"),
		ipHdr: dnsIPv6HeaderLen,
		csOff: 6,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pkt := buildDNSDatagram(tc.src, tc.dst, 53, 5353, payload)
			udp := pkt[tc.ipHdr:]
			require.Len(t, udp, dnsUDPHeaderLen+len(payload))

			got := binary.BigEndian.Uint16(udp[tc.csOff : tc.csOff+2])
			require.NotZero(t, got)

			zeroed := make([]byte, len(pkt))
			copy(zeroed, pkt)
			copy(zeroed[tc.ipHdr+tc.csOff:tc.ipHdr+tc.csOff+2], []byte{0, 0})

			var sum uint32
			add := func(b []byte) {
				for i := 0; i+1 < len(b); i += 2 {
					sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
				}

				if len(b)%2 != 0 {
					sum += uint32(b[len(b)-1]) << 8
				}
			}

			if tc.ipHdr == dnsIPv6HeaderLen {
				add(zeroed[8:24])
				add(zeroed[24:40])
			} else {
				add(zeroed[12:16])
				add(zeroed[16:20])
			}

			pseudo := make([]byte, 8)
			binary.BigEndian.PutUint32(pseudo[0:4], uint32(len(udp)))
			pseudo[7] = unix.IPPROTO_UDP
			add(pseudo)
			add(zeroed[tc.ipHdr:])

			for sum>>16 != 0 {
				sum = (sum & 0xffff) + (sum >> 16)
			}

			assert.Equal(t, uint16(^sum), got)
		})
	}
}
func TestQuestionHost(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		want string
	}{{
		name: "ads.example.com.",
		want: "ads.example.com",
	}, {
		name: "example.org",
		want: "example.org",
	}, {
		name: ".",
		want: "",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, questionHost(tc.name))
		})
	}
}
func TestDNSQueueHandlePacketVerdictError(t *testing.T) {
	t.Parallel()

	id := uint32(7)
	payload := []byte("not a dns message")

	q := newTestQueue()
	q.logger = slogutil.NewDiscardLogger()

	attr := nfqueue.Attribute{PacketID: &id, Payload: &payload}
	setter := &testVerdictSetter{err: errors.New("netlink send: i/o timeout")}

	// A verdict the kernel does not take must not stop the receive loop: the
	// packets would pile up unanswered and every query would time out.
	assert.Zero(t, q.handlePacket(setter, attr))
	assert.Equal(t, 1, setter.calls)
}
