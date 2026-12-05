package dnsforward

import "github.com/miekg/dns"

// svcParamECH is the SvcParamKey of the encrypted client hello parameter, see
// RFC 9460 and RFC 9849.  A client that receives it may hide its server name
// from the SNI filter, so the responses of this mod never carry it.
const svcParamECH = dns.SVCB_ECHCONFIG

// stripECH removes the ech parameter from the HTTPS resource records of resp.
// It returns true if any record was changed.  resp must not be nil.
func stripECH(resp *dns.Msg) (changed bool) {
	sections := [][]dns.RR{resp.Answer, resp.Ns, resp.Extra}
	for _, rrs := range sections {
		for _, rr := range rrs {
			h, ok := rr.(*dns.HTTPS)
			if !ok || len(h.Value) == 0 {
				continue
			}

			kept := h.Value[:0]
			for _, kv := range h.Value {
				if kv.Key() == svcParamECH {
					changed = true

					continue
				}

				kept = append(kept, kv)
			}

			h.Value = kept
		}
	}

	return changed
}
