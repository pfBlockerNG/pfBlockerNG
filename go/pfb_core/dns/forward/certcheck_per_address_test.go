package forward

import (
	"context"
	"crypto/tls"
	"net"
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

// Scenario (#4410 review): the hostname is covered when any address's trusted certificate covers it. The first address presents a
// certificate for the host, the second a trusted one that does not name it: the host stays covered.
func TestTheHostIsCoveredWhenAnyAddressesCertificateCoversIt(t *testing.T) {
	boot := newPlainServer(t, twoAddresses)
	first, pool := certFor(t, []string{"dns.test"}, "127.0.0.1")
	second, _ := certFor(t, []string{"other.test"}, "127.0.0.2")
	pool.AddCert(second.Leaf)
	var port uint16
	for range 50 {
		l1, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{first}})
		if err != nil {
			t.Fatal(err)
		}
		port = netip.MustParseAddrPort(l1.Addr().String()).Port()
		l2, err := tls.Listen("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port).String(),
			&tls.Config{Certificates: []tls.Certificate{second}})
		if err != nil {
			_ = l1.Close()
			continue
		}
		for _, l := range []net.Listener{l1, l2} {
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
		}
		break
	}
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	got := CheckCertificates(ctx, []Server{{Transport: DoT, Host: "dns.test", Addr: netip.AddrPortFrom(netip.Addr{}, port)}},
		[]netip.AddrPort{boot.addr}, &tls.Config{RootCAs: pool}, time.Second)
	if len(got) != 1 || !got[0].Checked || !got[0].HostCovered || !slices.Equal(got[0].Covered, []string{"127.0.0.1", "127.0.0.2"}) {
		t.Errorf("dns.test covered by 127.0.0.1's certificate only: %+v; want the host covered, both addresses covered", got)
	}
}
