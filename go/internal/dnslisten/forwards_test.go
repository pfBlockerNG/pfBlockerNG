package dnslisten

import (
	"net/netip"
	"testing"
)

// Scenario (#4410): Standalone takes over from the DNS Resolver only with a server it can forward to. A custom server row is its
// transport, then its server; the servers learned from DHCP, PPP or OpenVPN count only while the System transport is plain DNS, as
// an encrypted one leaves them out (they have no TLS host name).
func TestStandaloneTakesOverWithACustomRowOrALearnedServerItForwardsTo(t *testing.T) {
	for _, c := range []struct {
		name     string
		settings Settings
		want     bool
	}{
		{"a custom row over DoT", Settings{"servers": "custom", "customServers": "dot 9.9.9.9 dns.quad9.net"}, true},
		{"a custom row with DoH's port", Settings{"servers": "custom", "customServers": "doh dns.example:8443"}, true},
		{"a custom row with a DoH URL", Settings{"servers": "custom", "customServers": "doh https://dns.example/q"}, false},
		{"a custom row over no transport", Settings{"servers": "custom", "customServers": "9.9.9.9 dns.quad9.net"}, false},
		{"a learned server over Normal", Settings{"servers": "system", "transport": "normal"}, true},
		{"a learned server over Encrypted (Auto)", Settings{"servers": "system", "transport": "auto"}, false},
	} {
		c.settings["mode"] = "standalone"
		f := &Facts{}
		f.System.AllowOverride = true
		f.System.DynamicServers = []string{"198.51.100.53"}
		p, _ := PlanOf(Inputs{PfbDNS: c.settings, On: true, Enabled: true}, f)
		if got := p != nil && p.Standalone; got != c.want {
			t.Errorf("%s: Standalone %t, want %t", c.name, got, c.want)
		}
	}
}

// Scenario (#4410): a custom server row's server is its IP address, its hostname, or both; with Encrypted (Auto) or (DoH) the hostname
// may carry DoH's port (1-65535). A URL, an IP address with a port, or a port another transport would not use, is no server.
func TestACustomServerIsItsIPAddressItsHostnameOrBoth(t *testing.T) {
	for _, c := range []struct {
		transport, line string
		want            Server
		ok              bool
	}{
		{"dot", "9.9.9.9", Server{Transport: "dot", Addr: netip.MustParseAddrPort("9.9.9.9:0")}, true},
		{"dot", "dns.quad9.net", Server{Transport: "dot", Host: "dns.quad9.net"}, true},
		{"dot", "9.9.9.9 dns.quad9.net", Server{Transport: "dot", Addr: netip.MustParseAddrPort("9.9.9.9:0"), Host: "dns.quad9.net"}, true},
		{"doh", "dns.example:8443", Server{Transport: "doh", Host: "dns.example", DoHPort: 8443}, true},
		{"auto", "2620:fe::fe dns.example:8443", Server{Transport: "auto", Addr: netip.MustParseAddrPort("[2620:fe::fe]:0"), Host: "dns.example",
			DoHPort: 8443}, true},
		{"dot", "dns.example:853", Server{}, false},
		{"doq", "9.9.9.9 dns.example:853", Server{}, false},
		{"doh", "dns.example:0", Server{}, false},
		{"doh", "dns.example:65536", Server{}, false},
		{"auto", "192.0.2.1 dns.example:65589", Server{}, false},
		{"auto", "dns.example:70000", Server{}, false},
		{"auto", "dns.example:0", Server{}, false},
		{"auto", "dns.example:8443", Server{Transport: "auto", Host: "dns.example", DoHPort: 8443}, true},
		{"dot", "dns.quad9.net.", Server{Transport: "dot", Host: "dns.quad9.net"}, true},
		{"doh", "dns.quad9.net.:8443", Server{Transport: "doh", Host: "dns.quad9.net", DoHPort: 8443}, true},
		// the IP Address carries no port: the old address:port form is gone
		{"udp", "192.0.2.53:5353", Server{}, false},
		{"dot", "192.0.2.53:853", Server{}, false},
		{"doh", "https://dns.example/dns-query", Server{}, false},
		{"auto", "https://9.9.9.9/dns-query", Server{}, false},
	} {
		got, ok := CustomServer(c.transport, c.line)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("%s %q: %+v %t, want %+v %t", c.transport, c.line, got, ok, c.want, c.ok)
		}
	}
}

// Scenario (#4672): Standalone with no server to forward to yet serves Unbound mode until one appears, so its clients are answered, and
// filtered; with the DNS Resolver disabled there is nothing to answer from, and pfB-DNS listens on nothing.
func TestStandaloneWithNoServerServesUnboundModeUntilOneAppears(t *testing.T) {
	f := &Facts{}
	f.Resolver.Enabled = true
	in := Inputs{PfbDNS: Settings{"mode": "standalone", "servers": "system"}, On: true, Enabled: true}

	p, warnings := PlanOf(in, f)
	if p == nil || p.Standalone || len(p.Listen) == 0 || len(warnings) == 0 {
		t.Fatalf("no server: plan %+v, warnings %q; want Unbound mode serving, and a warning", p, warnings)
	}

	f.System.AllowOverride = true
	f.System.DynamicServers = []string{"198.51.100.53"}
	if p, _ := PlanOf(in, f); p == nil || !p.Standalone {
		t.Errorf("a learned server: plan %+v, want Standalone", p)
	}

	f.System.DynamicServers, f.Resolver.Enabled = nil, false
	if p, _ := PlanOf(in, f); p != nil {
		t.Errorf("no server and the Resolver disabled: plan %+v, want none", p)
	}
}
