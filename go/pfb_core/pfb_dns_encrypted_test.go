package main

import (
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4410): Encrypted asks every forwarded server over the encrypted order, the public resolvers of the fallback chain
// included, under the name their certificates carry; Normal asks them all in plain DNS. A domain override keeps the transport the
// DNS Resolver gives it.
func TestEncryptedAsksEveryServerOverTheEncryptedOrderAndNormalInPlainDNS(t *testing.T) {
	f := factsOf(t, lanFacts)
	for _, c := range []struct {
		transport string
		want      forward.Transport
		hosts     bool
	}{{"encrypted", forward.Transport("encrypted"), true}, {"normal", forward.UDP, false}} {
		in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "transport": c.transport}), pfbDNS: true, enabled: true}
		cfg, _ := dnsConfigOf(in, f)
		fallback := cfg.Forward.Fallback
		if len(fallback) != 10 {
			t.Fatalf("%s: fallback %v, want the System server and nine public ones", c.transport, fallback)
		}
		for i, s := range fallback {
			if s.Transport != c.want || (i > 0 && (s.Host != "") != c.hosts) { // the System server keeps its own name, if any
				t.Errorf("%s: fallback server %+v, want transport %q with a TLS name %t", c.transport, s, c.want, c.hosts)
			}
		}
		if got := cfg.Forward.Domains[0].Servers[0]; got != (forward.Server{Transport: forward.UDP, Addr: netip.MustParseAddrPort("10.0.0.53:5300")}) {
			t.Errorf("%s: the domain override is asked as %+v, want the Resolver's plain DNS", c.transport, got)
		}
		in.pfbdns["mode"], in.pfbdns["servers"] = "standalone", "custom"
		in.pfbdns["customServers"] = "9.9.9.9 dns.quad9.net\nhttps://dns.example/q"
		cfg, _ = dnsConfigOf(in, f)
		if c.transport == "encrypted" && (len(cfg.Forward.Servers) != 2 || cfg.Forward.Servers[0].Transport != c.want ||
			cfg.Forward.Servers[1].Transport != forward.DoH || cfg.Forward.Servers[1].Path != "/q") {
			t.Errorf("Standalone custom, Encrypted: %+v; want the address over the encrypted order and the URL over DoH", cfg.Forward.Servers)
		}
	}
}
