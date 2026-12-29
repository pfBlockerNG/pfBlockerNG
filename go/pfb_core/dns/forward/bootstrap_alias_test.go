package forward

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#6319): the host name of a server is an alias with a shorter TTL than the address it leads to. Once the alias expires, the
// name is resolved again and the server is asked at its new address.
func TestAServersHostNameIsResolvedAgainOnceItsAliasExpires(t *testing.T) {
	old, moved := aRecord("192.0.2.9", 3600), aRecord("192.0.2.10", 3600)
	aliased := func(address answerer) answerer {
		return func(q dnsmessage.Message) dnsmessage.Message {
			m := address(q)
			if len(m.Answers) == 1 {
				target := dnsmessage.MustNewName("target.test.")
				alias := dnsmessage.Resource{Header: m.Answers[0].Header, Body: &dnsmessage.CNAMEResource{CNAME: target}}
				alias.Header.Type, alias.Header.TTL = dnsmessage.TypeCNAME, 120
				m.Answers[0].Header.Name = target
				m.Answers = []dnsmessage.Resource{alias, m.Answers[0]}
			}
			return m
		}
	}
	boot := newPlainServer(t, aliased(old))
	clock := newClock()
	r := newRouter(t, Config{Servers: []Server{{Transport: DoT, Host: "dns.test"}}, Bootstrap: []netip.AddrPort{boot.addr}}, clock, Seams{})
	for _, step := range []struct {
		wait time.Duration
		want string
	}{{0, "192.0.2.9"}, {119 * time.Second, "192.0.2.9"}, {2 * time.Second, "192.0.2.10"}} {
		clock.advance(step.wait)
		if a := r.def.upstreams[0].addresses(t.Context()); len(a) != 1 || a[0].String() != step.want {
			t.Errorf("after another %v the server's addresses are %v, want %s", step.wait, a, step.want)
		}
		boot.answer(aliased(moved))
	}
}
