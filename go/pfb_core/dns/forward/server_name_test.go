package forward

import (
	"net/netip"
	"testing"
)

// Scenario (#4414 CodeRabbit): a server given by address, host and DoH port names the port for every transport that may use DoH,
// so two rows that differ only in DoH's port are told apart on DNS > Status.
func TestAServerGivenByAddressHostAndDoHPortNamesThePort(t *testing.T) {
	for _, c := range []struct {
		s    Server
		want string
	}{
		{Server{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.9:0"), Host: "auto.example", DoHPort: 8443}, "auto://192.0.2.9:8443#auto.example"},
		{Server{Transport: DoH, Addr: netip.MustParseAddrPort("192.0.2.9:0"), Host: "auto.example", DoHPort: 8443}, "doh://192.0.2.9:8443#auto.example"},
		{Server{Transport: Auto, Addr: netip.MustParseAddrPort("[2001:db8::9]:0"), DoHPort: 8443}, "auto://[2001:db8::9]:8443"},
		{Server{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.9:0"), Host: "auto.example"}, "auto://192.0.2.9#auto.example"},
	} {
		if got := c.s.String(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.s, got, c.want)
		}
	}
}
