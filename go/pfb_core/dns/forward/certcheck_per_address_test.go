package forward

import (
	"context"
	"crypto/tls"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// Scenario (#4410 review): a server named by host is checked at each address the bootstrap resolved, and each address is judged by
// the certificate read there. With DoT listening only on the second address, the server is checked there, not failed.
func TestTheCertificateCheckHandshakesEveryAddressOfTheServer(t *testing.T) {
	boot := newPlainServer(t, twoAddresses)
	cert, pool := certFor(t, []string{"dns.test"}, "127.0.0.2")
	l, err := tls.Listen("tcp4", "127.0.0.2:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	port := netip.MustParseAddrPort(l.Addr().String()).Port()
	for _, row := range []Transport{DoT, Auto} {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		got := CheckCertificates(ctx, []Server{{Transport: row, Host: "dns.test", Addr: netip.AddrPortFrom(netip.Addr{}, port)}},
			[]netip.AddrPort{boot.addr}, &tls.Config{RootCAs: pool}, time.Second)
		cancel()
		if len(got) != 1 {
			t.Fatalf("%s: %d results for one server", row, len(got))
		}
		if r := got[0]; !r.Checked || r.Failed || r.Transport != DoT || !r.HostCovered || !slices.Equal(r.Covered, []string{"127.0.0.2"}) {
			t.Errorf("%s, DoT only at 127.0.0.2: %+v; want checked over DoT, the host and 127.0.0.2 covered, 127.0.0.1 not", row, r)
		}
	}
}
