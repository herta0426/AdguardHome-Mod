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

		resp := nodataResponse(query)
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

		resp := nodataResponse(query)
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
