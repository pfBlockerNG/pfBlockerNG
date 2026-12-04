package dnslisten

import "testing"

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
		{"a custom row with a DoH URL", Settings{"servers": "custom", "customServers": "doh https://dns.example/q"}, true},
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
