package forward

import (
	"net/netip"
	"testing"
)

// Scenario (#4410 review): an Encrypted (Auto) row given as https://dns.example:8443/q asks DoH (HTTP/3 and HTTP/2) at the URL's
// port, and DoQ and DoT at the same host on 853.
func TestADoHURLsPortIsDoHsOnly(t *testing.T) {
	s := Server{Transport: Auto, Host: "dns.example", Path: "/q", DoHPort: 8443}
	a := netip.MustParseAddr("192.0.2.1")
	for t2, want := range map[Transport]uint16{DoQ: 853, DoT: 853, DoH3: 8443, DoH2: 8443} {
		ts := s
		ts.Transport = t2
		if got := ts.endpoint(a).Port(); got != want {
			t.Errorf("%s at port %d, want %d", t2, got, want)
		}
	}
}
