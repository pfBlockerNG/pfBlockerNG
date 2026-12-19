package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4414 CodeRabbit, #4672): DNS > Status checks the servers pfB-DNS forwards to now, by the plan the forwarder follows, not
// by the stored mode. Standalone with no usable custom row runs as Unbound mode, so the System servers of its fallback chain are
// checked; with the Resolver disabled too, or pfB-DNS off, nothing is served and nothing is checked, though a row on DNS General
// still resolves.
func TestTheServerCheckFollowsThePlanInEffect(t *testing.T) {
	names := func(list []forward.Server) []string {
		out := []string{}
		for _, s := range list {
			out = append(out, s.String())
		}
		return out
	}
	custom := map[string]any{"mode": "standalone", "servers": "custom", "customServers": "doq 1.1.1.1"}
	empty := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"mode": "standalone", "servers": "custom", "customServers": ""}), pfbDNS: true, enabled: true}
	noResolver := strings.Replace(lanFacts, `"enabled":true`, `"enabled":false`, 1)
	for _, c := range []struct {
		name  string
		in    dnsInputs
		facts string
		want  []string
	}{
		{"Standalone in effect", dnsInputs{pfbdns: pfbdnsValues(custom), pfbDNS: true, enabled: true}, lanFacts, []string{"doq://1.1.1.1:853"}},
		{"no usable custom row", empty, lanFacts, []string{"udp://192.0.2.53:53#dns.example"}},
		{"no usable custom row and no Resolver", empty, noResolver, []string{}},
	} {
		servers, _ := factsOf(t, c.facts).serversToCheck(c.in)
		if got := names(servers); !slices.Equal(got, c.want) {
			t.Errorf("%s: checked %v, want %v", c.name, got, c.want)
		}
	}

	servers, boot := factsOf(t, lanFacts).serversToCheck(dnsInputs{pfbdns: pfbdnsValues(custom)})
	if len(servers) != 0 || len(boot) == 0 {
		t.Errorf("nothing served: checked %v with bootstrap %v; want nothing checked, and a bootstrap for a row", names(servers), boot)
	}
}
