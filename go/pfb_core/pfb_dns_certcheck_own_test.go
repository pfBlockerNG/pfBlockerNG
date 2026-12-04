package main

import (
	"slices"
	"strings"
	"testing"
)

// Scenario (#4410 review): the certificate check reads the servers pfB-DNS forwards to, so a System server that is one of the
// addresses pfB-DNS listens on, which the forwarder leaves out, is not checked either.
func TestTheCertificateCheckLeavesOutASystemServerThatIsPfbDNSItself(t *testing.T) {
	f := factsOf(t, strings.Replace(lanFacts, `"servers":[{"address":"192.0.2.53","host":"dns.example"}]`,
		`"servers":[{"address":"192.168.1.1","host":"fw.home.arpa"},{"address":"192.0.2.53","host":"dns.example"}]`, 1))
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "transport": "dot"}), pfbDNS: true, dnsbl: true, enabled: true}
	servers, _ := f.certCheckServers(in)
	var got []string
	for _, s := range servers {
		got = append(got, s.String())
	}
	if want := []string{"dot://192.0.2.53:853#dns.example"}; !slices.Equal(got, want) {
		t.Errorf("checked %v, want %v: 192.168.1.1 is where pfB-DNS listens", got, want)
	}
}
