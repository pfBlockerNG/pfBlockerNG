package forward

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Scenario (#4414 round 4): an Encrypted (Auto) server that answers over DoT alone works, and its reason stays empty: the
// transports tried before DoT are no reason once one answered.
func TestAWorkingAddressCarriesNoReasonFromTheTransportsThatFailedBefore(t *testing.T) {
	answers := &plainServer{}
	answers.answer(aRecord("192.0.2.35", 60))
	cert, pool := certFor(t, []string{"dns.test"})
	c := checkOne(t, Server{Transport: Auto, Addr: serveDoT(t, cert, answers), Host: "dns.test"}, nil, &tls.Config{RootCAs: pool})
	if len(c.Addresses) != 1 || !c.Addresses[0].Works || c.Addresses[0].Transport != DoT || c.Addresses[0].Reason != "" {
		t.Errorf("%+v; want it working over DoT, with no reason", c)
	}
}

// Scenario (#4414 round 4): when the check's bound runs out while the bootstrap is still resolving a host, the row says the check
// timed out, not that the bootstrap did not resolve the host.
func TestAHostStillResolvingWhenTheCheckRunsOutSaysTheCheckTimedOut(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	got := CheckServers(ctx, []Server{{Transport: DoT, Host: "dns.test"}}, []netip.AddrPort{netip.MustParseAddrPort(silent.LocalAddr().String())},
		nil, time.Second)
	if len(got) != 1 || len(got[0].Addresses) != 0 || !strings.Contains(got[0].Reason, "timed out") {
		t.Errorf("%+v; want no address, the check timed out", got)
	}
}

// Scenario (#4414 round 4): a DoH server given by host and port alone names its port.
func TestAServerGivenByHostAndDoHPortNamesThePort(t *testing.T) {
	for tr, want := range map[Transport]string{Auto: "auto://dns.example:8443", DoH: "doh://dns.example:8443"} {
		if got := (Server{Transport: tr, Host: "dns.example", DoHPort: 8443}).String(); got != want {
			t.Errorf("%s: %q, want %q", tr, got, want)
		}
	}
	if got := (Server{Transport: DoT, Host: "dns.example"}).String(); got != "dot://dns.example" {
		t.Errorf("DoT: %q, want dot://dns.example", got)
	}
}
