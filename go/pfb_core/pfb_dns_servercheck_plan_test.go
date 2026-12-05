package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4414 CodeRabbit): DNS > Status checks the servers pfB-DNS forwards to now, by the plan the forwarder follows, not by the
// stored mode. With nothing served, nothing is checked, though a row on DNS General still resolves: pfB-DNS off, or a Standalone setup
// with no usable custom row, where pfB-DNS does not take over and Unbound keeps its port (since #4303 config.xml never moves the
// Resolver, so no moved Resolver makes pfB-DNS forward through the System servers instead).
func TestTheServerCheckFollowsThePlanInEffect(t *testing.T) {
	names := func(list []forward.Server) []string {
		out := []string{}
		for _, s := range list {
			out = append(out, s.String())
		}
		return out
	}
	custom := map[string]any{"mode": "standalone", "servers": "custom", "customServers": "doq 1.1.1.1"}
	for _, c := range []struct {
		name string
		in   dnsInputs
		want []string
	}{
		{"Standalone in effect", dnsInputs{pfbdns: pfbdnsValues(custom), pfbDNS: true, enabled: true}, []string{"doq://1.1.1.1:853"}},
		{"no usable custom row", dnsInputs{pfbdns: pfbdnsValues(map[string]any{"mode": "standalone", "servers": "custom", "customServers": ""}),
			pfbDNS: true, enabled: true}, []string{}},
	} {
		servers, _ := factsOf(t, lanFacts).serversToCheck(c.in)
		if got := names(servers); !slices.Equal(got, c.want) {
			t.Errorf("%s: checked %v, want %v", c.name, got, c.want)
		}
	}

	servers, boot := factsOf(t, lanFacts).serversToCheck(dnsInputs{pfbdns: pfbdnsValues(custom)})
	if len(servers) != 0 || len(boot) == 0 {
		t.Errorf("nothing served: checked %v with bootstrap %v; want nothing checked, and a bootstrap for a row", names(servers), boot)
	}
}
