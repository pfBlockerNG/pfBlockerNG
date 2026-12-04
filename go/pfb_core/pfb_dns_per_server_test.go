package main

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// systemTransports is how the System transport setting names each option, and the transport the forwarder asks over.
var systemTransports = map[string]forward.Transport{
	"normal": forward.UDP, "auto": forward.Transport("auto"), "doq": forward.DoQ, "doh": forward.Transport("doh"), "dot": forward.DoT,
}

// Scenario (#4410): the System transport, one of five, applies to the System servers and to the public resolvers of the Unbound
// fallback chain alike; an encrypted one asks the public resolvers under the name their certificates carry, Normal in plain DNS.
// A domain override keeps the transport the DNS Resolver gives it.
func TestTheSystemTransportAppliesToTheSystemServersAndThePublicFallback(t *testing.T) {
	f := factsOf(t, lanFacts)
	for setting, want := range systemTransports {
		in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "transport": setting}), pfbDNS: true, enabled: true}
		cfg, _ := dnsConfigOf(in, f)
		if len(cfg.Forward.Fallback) != 10 {
			t.Fatalf("%s: fallback %v, want the System server and nine public ones", setting, cfg.Forward.Fallback)
		}
		for i, s := range cfg.Forward.Fallback {
			if s.Transport != want || (i > 0 && (s.Host != "") != (want != forward.UDP)) {
				t.Errorf("%s: fallback server %+v, want transport %q, a TLS name only when encrypted", setting, s, want)
			}
		}
		if got := cfg.Forward.Domains[0].Servers[0]; got != (forward.Server{Transport: forward.UDP, Addr: netip.MustParseAddrPort("10.0.0.53:5300")}) {
			t.Errorf("%s: the domain override is asked as %+v, want the Resolver's plain DNS", setting, got)
		}
	}
}

// Scenario (#4410): each custom server row carries its own transport: an IP address, a hostname, or both. With Encrypted (Auto) or
// (DoH) the hostname may carry DoH's port, which DoQ and DoT, at the same host on their own port, do not use; a port on a row that
// cannot speak DoH, or a URL, is no server.
func TestEachCustomServerRowIsAskedOverItsOwnTransport(t *testing.T) {
	f := factsOf(t, lanFacts)
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "mode": "standalone", "servers": "custom",
		"customServers": "dot 9.9.9.9 dns.quad9.net\ndoh dns.example:8443\nnormal 192.0.2.7\nauto dns.example\ndoq dns.example:853\n" +
			"auto 192.0.2.9 auto.example:8443\ndoh https://dns.example/q\ndot 1.1.1.1"}), pfbDNS: true, enabled: true}
	cfg, _ := dnsConfigOf(in, f)
	got := cfg.Forward.Servers
	want := []forward.Server{
		{Transport: forward.DoT, Addr: netip.MustParseAddrPort("9.9.9.9:0"), Host: "dns.quad9.net"},
		{Transport: "doh", Host: "dns.example", DoHPort: 8443},
		{Transport: forward.UDP, Addr: netip.MustParseAddrPort("192.0.2.7:0")},
		{Transport: "auto", Host: "dns.example"},
		{Transport: "auto", Addr: netip.MustParseAddrPort("192.0.2.9:0"), Host: "auto.example", DoHPort: 8443},
		{Transport: forward.DoT, Addr: netip.MustParseAddrPort("1.1.1.1:0")},
	}
	if len(got) != len(want) {
		t.Fatalf("custom rows gave %+v; want %+v", got, want)
	}
	for i := range want {
		if got[i].Transport != want[i].Transport || got[i].Host != want[i].Host || got[i].Path != want[i].Path ||
			got[i].DoHPort != want[i].DoHPort || got[i].Addr.Addr() != want[i].Addr.Addr() {
			t.Errorf("row %d: %+v, want %+v", i, got[i], want[i])
		}
	}
}

// Scenario (#4410): while the System transport is encrypted, the servers learned from DHCP, PPP or OpenVPN (no TLS name) are left
// out; with Normal they are kept when the DNS server list may be overridden.
func TestAnEncryptedSystemTransportLeavesOutTheLearnedServers(t *testing.T) {
	f := factsOf(t, lanFacts)
	f.System.AllowOverride = true
	for setting, want := range systemTransports {
		in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "transport": setting}), pfbDNS: true, enabled: true}
		cfg, _ := dnsConfigOf(in, f)
		learned := slices.ContainsFunc(cfg.Forward.Fallback, func(s forward.Server) bool { return s.Addr.Addr().String() == "198.51.100.53" })
		if learned != (want == forward.UDP) {
			t.Errorf("%s: the learned server 198.51.100.53 in the fallback %t, want %t", setting, learned, want == forward.UDP)
		}
	}
}

// Scenario (#4410): the save-time certificate check covers every encrypted server the user gave: the encrypted custom rows, or the
// System servers when the System transport is encrypted (in Unbound mode not the built-in public resolvers); no Normal server.
func TestTheCertificateCheckCoversEveryEncryptedServerTheUserGave(t *testing.T) {
	f := factsOf(t, lanFacts)
	names := func(list []forward.Server) []string {
		out := []string{}
		for _, s := range list {
			out = append(out, s.String())
		}
		return out
	}
	for _, c := range []struct {
		over map[string]any
		want []string
	}{
		{map[string]any{"transport": "normal"}, []string{}},
		{map[string]any{"transport": "dot"}, []string{"dot://192.0.2.53:853#dns.example"}},
		{map[string]any{"transport": "dot", "mode": "standalone"}, []string{"dot://192.0.2.53:853#dns.example"}},
		{map[string]any{"transport": "dot", "mode": "standalone", "servers": "custom", "customServers": "normal 9.9.9.9\ndoq 1.1.1.1\nauto dns.example:8443"},
			[]string{"doq://1.1.1.1:853", "auto://dns.example"}},
	} {
		servers, _ := f.certCheckServers(dnsInputs{pfbdns: pfbdnsValues(c.over)})
		if got := names(servers); !slices.Equal(got, c.want) {
			t.Errorf("%v: checked %v, want %v", c.over, got, c.want)
		}
	}
}
