package main

import (
	"testing"
)

// Scenario (#4410): Encrypted leaves out the servers learned from DHCP, PPP or OpenVPN (no TLS name, usually the ISP's plain
// resolvers); Normal keeps them when the DNS server list may be overridden.
func TestEncryptedLeavesOutTheLearnedServers(t *testing.T) {
	f := factsOf(t, lanFacts)
	f.System.AllowOverride = true
	for transport, want := range map[string]bool{"normal": true, "encrypted": false} {
		in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "transport": transport}), pfbDNS: true, enabled: true}
		cfg, _ := dnsConfigOf(in, f)
		learned := false
		for _, s := range cfg.Forward.Fallback {
			learned = learned || s.Addr.Addr().String() == "198.51.100.53"
		}
		if learned != want {
			t.Errorf("%s: the learned server 198.51.100.53 in the fallback %t, want %t", transport, learned, want)
		}
	}
}
