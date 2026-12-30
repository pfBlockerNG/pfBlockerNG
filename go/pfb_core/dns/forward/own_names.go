package forward

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// ownZones are the zones whose names mean nothing outside the network, or have no servers at all (#4357): the ones Unbound answers
// itself out of the box. Without localhost, which has addresses.
var ownZones = func() map[string]bool {
	zones := map[string]bool{}
	for _, z := range []string{"test", "invalid", "onion", "home.arpa", "resolver.arpa", "service.arpa", // RFC 6761, 7686, 8375, 9462, 9665
		"0.in-addr.arpa", "10.in-addr.arpa", "127.in-addr.arpa", "254.169.in-addr.arpa", "168.192.in-addr.arpa", // RFC 6303
		"2.0.192.in-addr.arpa", "100.51.198.in-addr.arpa", "113.0.203.in-addr.arpa", "255.255.255.255.in-addr.arpa",
		strings.Repeat("0.", 32) + "ip6.arpa", loopback6, "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
		"8.b.d.0.1.0.0.2.ip6.arpa"} {
		zones[z] = true
	}
	for i := 16; i < 32; i++ {
		zones[strconv.Itoa(i)+".172.in-addr.arpa"] = true
	}
	for i := 64; i < 128; i++ { // RFC 7793
		zones[strconv.Itoa(i)+".100.in-addr.arpa"] = true
	}
	return zones
}()

var loopback6 = "1." + strings.Repeat("0.", 31) + "ip6.arpa"

// ownTTL is the TTL of these answers, in seconds: a client that asks for a name before its host is there asks again soon.
const ownTTL = 60

const (
	rcodeNXDomain = 3
	typeDS        = 43
)

// ownAnswer is the reply to wire, which refuse let through, when no server may see it (#4357): a name in ownZones or in the system's domain does
// not exist, but the zone itself does; localhost has the loopback addresses, and they have its name; an address asked of a name without
// a dot (a host's short name) does not exist. nil for any other query.
func (r *Router) ownAnswer(wire []byte) []byte {
	name, qtype := questionName(wire), binary.BigEndian.Uint16(wire[questionEnd(wire)-4:])
	from := name
	if qtype == typeDS && (ownZones[name] || name == "localhost" || name == r.cfg.LocalDomain) {
		// the parent zone's: its proof that the zone is unsigned lets a client that validates take these answers (RFC 8375 4)
		if _, from, _ = strings.Cut(name, "."); r.ownZone(from) == "" {
			return nil
		}
	}
	zone, rcode := "", 0
	var data []byte
	switch {
	case name == "localhost" || strings.HasSuffix(name, ".localhost"):
		zone = "localhost"
		if qtype == dnswire.TYPE_A {
			data = netip.AddrFrom4([4]byte{127, 0, 0, 1}).AsSlice()
		} else if qtype == dnswire.TYPE_AAAA {
			data = netip.IPv6Loopback().AsSlice()
		}
	case name == "1.0.0.127.in-addr.arpa" || name == loopback6:
		zone = name
		if qtype == dnswire.TYPE_PTR {
			data, _ = dnswire.EncodeName("localhost.")
		}
	default:
		zone = r.ownZone(from)
		if zone == "" && (qtype == dnswire.TYPE_A || qtype == dnswire.TYPE_AAAA) && name != "" && !strings.Contains(name, ".") {
			zone = "."
		}
		if zone == "" {
			return nil
		}
		if zone != name && name != r.cfg.LocalDomain {
			rcode = rcodeNXDomain
		}
	}
	q, _, _ := dnswire.ParseQuery(wire) // it parsed for refuse
	m := replyTo(q, rcode)
	if data != nil {
		m.Answers = []dnswire.RR{{Name: q.Questions[0].Name, Rtype: qtype, Rclass: dnswire.CLASS_IN, TTL: ownTTL, Rdata: data}}
	} else {
		soa, _ := dnswire.RRFromText(fmt.Sprintf("%s %d IN SOA localhost. nobody.invalid. 1 3600 1200 604800 %[2]d", zone, ownTTL))
		m.Authority = []dnswire.RR{soa}
	}
	reply, _ := dnswire.Encode(m) // what was parsed encodes; no reply would be a SERVFAIL
	return reply
}

// ownZone is the zone of pfB-DNS's own that holds name; "" when none does.
func (r *Router) ownZone(name string) string {
	for z := name; z != ""; _, z, _ = strings.Cut(z, ".") {
		if ownZones[z] || z == r.cfg.LocalDomain {
			return z
		}
	}
	return ""
}
