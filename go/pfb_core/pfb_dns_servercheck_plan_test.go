package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4414 CodeRabbit): DNS > Status checks the servers pfB-DNS forwards to now, by the plan the forwarder follows, not by the
// stored mode. A Standalone setup that is not in effect (pfB-DNS off while the Resolver is moved, or no usable custom row) forwards
// through the System servers, so those are checked; with nothing served, nothing is, though a row on DNS General still resolves.
func TestTheServerCheckFollowsThePlanInEffect(t *testing.T) {
	names := func(list []forward.Server) []string {
		out := []string{}
		for _, s := range list {
			out = append(out, s.String())
		}
		return out
	}
	custom := map[string]any{"mode": "standalone", "servers": "custom", "customServers": "doq 1.1.1.1"}
	system := []string{"udp://192.0.2.53:53#dns.example"}
	for _, c := range []struct {
		name string
		in   dnsInputs
		want []string
	}{
		{"Standalone in effect", dnsInputs{pfbdns: pfbdnsValues(custom), pfbDNS: true, enabled: true}, []string{"doq://1.1.1.1:853"}},
		{"pfB-DNS off, the Resolver moved", dnsInputs{pfbdns: pfbdnsValues(custom)}, system},
		{"no usable custom row", dnsInputs{pfbdns: pfbdnsValues(map[string]any{"mode": "standalone", "servers": "custom", "customServers": ""}),
			pfbDNS: true, enabled: true}, system},
	} {
		servers, _ := factsOf(t, lanFacts).serversToCheck(c.in)
		if got := names(servers); !slices.Equal(got, c.want) {
			t.Errorf("%s: checked %v, want %v", c.name, got, c.want)
		}
	}

	f := factsOf(t, lanFacts)
	f.Resolver.Moved = false
	servers, boot := f.serversToCheck(dnsInputs{pfbdns: pfbdnsValues(custom)})
	if len(servers) != 0 || len(boot) == 0 {
		t.Errorf("nothing served: checked %v with bootstrap %v; want nothing checked, and a bootstrap for a row", names(servers), boot)
	}
}
