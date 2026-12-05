package dnsforward

import (
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newHTTPSRecord returns an HTTPS record with the given service parameters.
func newHTTPSRecord(params ...dns.SVCBKeyValue) (rr *dns.HTTPS) {
	return &dns.HTTPS{
		SVCB: dns.SVCB{
			Hdr: dns.RR_Header{
				Name:   "example.org.",
				Rrtype: dns.TypeHTTPS,
				Class:  dns.ClassINET,
			},
			Priority: 1,
			Target:   ".",
			Value:    params,
		},
	}
}

func TestStripECH(t *testing.T) {
	t.Parallel()

	ech := &dns.SVCBECHConfig{ECH: []byte{0, 0}}
	alpn := &dns.SVCBAlpn{Alpn: []string{"h2"}}
	hint := &dns.SVCBIPv4Hint{Hint: []net.IP{{192, 0, 2, 1}}}

	t.Run("removes_ech_only", func(t *testing.T) {
		t.Parallel()

		resp := &dns.Msg{}
		resp.Answer = []dns.RR{newHTTPSRecord(alpn, ech, hint)}

		assert.True(t, stripECH(resp))

		rr := resp.Answer[0].(*dns.HTTPS)
		requireKeys(t, rr, dns.SVCB_ALPN, dns.SVCB_IPV4HINT)
	})

	t.Run("keeps_records_without_ech", func(t *testing.T) {
		t.Parallel()

		resp := &dns.Msg{}
		resp.Answer = []dns.RR{newHTTPSRecord(alpn, hint)}

		assert.False(t, stripECH(resp))
		requireKeys(t, resp.Answer[0].(*dns.HTTPS), dns.SVCB_ALPN, dns.SVCB_IPV4HINT)
	})

	t.Run("ignores_other_records", func(t *testing.T) {
		t.Parallel()

		resp := &dns.Msg{}
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET},
			A:   net.IP{192, 0, 2, 1},
		}}

		assert.False(t, stripECH(resp))
	})

	t.Run("extra_section", func(t *testing.T) {
		t.Parallel()

		resp := &dns.Msg{}
		resp.Extra = []dns.RR{newHTTPSRecord(ech)}

		assert.True(t, stripECH(resp))
		assert.Empty(t, resp.Extra[0].(*dns.HTTPS).Value)
	})
}

// requireKeys asserts that h has exactly the given service parameter keys.
func requireKeys(t *testing.T, h *dns.HTTPS, keys ...dns.SVCBKey) {
	t.Helper()

	require.Len(t, h.Value, len(keys))

	for i, k := range keys {
		assert.Equal(t, k, h.Value[i].Key())
	}
}
