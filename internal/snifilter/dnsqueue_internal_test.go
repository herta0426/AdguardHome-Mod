//go:build linux

package snifilter

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// buildTestQuery returns the raw IPv6 UDP datagram of a query for host.
func buildTestQuery(t *testing.T, host string, qtype uint16) (pkt []byte, client, server netip.AddrPort) {
	t.Helper()

	client = netip.MustParseAddrPort("[2001:db8::1]:5353")
	server = netip.MustParseAddrPort("[2001:db8::53]:53")

	msg := &dns.Msg{}
	msg.SetQuestion(dns.Fqdn(host), qtype)

	data, err := msg.Pack()
	require.NoError(t, err)

	pkt = buildDNSDatagram6(client.Addr(), server.Addr(), client.Port(), server.Port(), data)

	return pkt, client, server
}

func TestParseDNSQuery(t *testing.T) {
	t.Parallel()

	pkt, client, server := buildTestQuery(t, "example.org", dns.TypeA)

	query, ok := parseDNSQuery(pkt)
	require.True(t, ok)

	assert.Equal(t, client, query.client)
	assert.Equal(t, server, query.server)
	require.Len(t, query.msg.Question, 1)
	assert.Equal(t, "example.org.", query.msg.Question[0].Name)

	testCases := []struct {
		name string
		pkt  []byte
	}{{
		name: "empty",
		pkt:  nil,
	}, {
		name: "short",
		pkt:  pkt[:dnsIPv6HeaderLen+dnsUDPHeaderLen-1],
	}, {
		name: "ipv4",
		pkt:  append([]byte{0x45}, pkt[1:]...),
	}, {
		name: "not_udp",
		pkt:  append(pkt[:6:6], append([]byte{unix.IPPROTO_TCP}, pkt[7:]...)...),
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, ok := parseDNSQuery(tc.pkt)
			assert.False(t, ok)
		})
	}
}

func TestNodataResponse(t *testing.T) {
	t.Parallel()

	pkt, client, server := buildTestQuery(t, "blocked.example", dns.TypeAAAA)

	query, ok := parseDNSQuery(pkt)
	require.True(t, ok)

	resp := nodataResponse(query)
	require.NotNil(t, resp)

	assert.Equal(t, byte(6), resp[0]>>4)
	assert.Equal(t, byte(unix.IPPROTO_UDP), resp[6])

	// The response travels from the server to the client.
	assert.Equal(t, server.Addr().As16(), [16]byte(resp[8:24]))
	assert.Equal(t, client.Addr().As16(), [16]byte(resp[24:40]))

	udp := resp[dnsIPv6HeaderLen:]
	assert.Equal(t, server.Port(), binary.BigEndian.Uint16(udp[0:2]))
	assert.Equal(t, client.Port(), binary.BigEndian.Uint16(udp[2:4]))

	msg := &dns.Msg{}
	require.NoError(t, msg.Unpack(udp[dnsUDPHeaderLen:]))

	assert.True(t, msg.Response)
	assert.Equal(t, dns.RcodeSuccess, msg.Rcode)
	assert.Equal(t, query.msg.Id, msg.Id)
	assert.Empty(t, msg.Answer)
	require.Len(t, msg.Question, 1)
	assert.Equal(t, "blocked.example.", msg.Question[0].Name)
}

func TestBuildDNSDatagram6Checksum(t *testing.T) {
	t.Parallel()

	pkt, _, _ := buildTestQuery(t, "example.com", dns.TypeA)

	udp := pkt[dnsIPv6HeaderLen:]
	got := binary.BigEndian.Uint16(udp[6:8])
	require.NotZero(t, got)

	// Zero the checksum field and sum the pseudo header and the segment with a
	// separate implementation, then compare.
	zeroed := make([]byte, len(pkt))
	copy(zeroed, pkt)
	copy(zeroed[dnsIPv6HeaderLen+6:dnsIPv6HeaderLen+8], []byte{0, 0})

	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}

		if len(b)%2 != 0 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}

	add(zeroed[8:24])
	add(zeroed[24:40])
	pseudo := make([]byte, 8)
	binary.BigEndian.PutUint32(pseudo[0:4], uint32(len(udp)))
	pseudo[7] = unix.IPPROTO_UDP
	add(pseudo)
	add(zeroed[dnsIPv6HeaderLen:])

	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	assert.Equal(t, uint16(^sum), got)
}
