package forward

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// certFor is a certificate naming names and ips, and a pool that trusts it.
func certFor(t *testing.T, names []string, ips ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "check"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// dotOnly serves a TLS handshake with cert on 127.0.0.1 and 127.0.0.2, at one port (DoT's TCP; nothing answers on UDP there).
func dotOnly(t *testing.T, cert tls.Certificate) uint16 {
	t.Helper()
	conf := &tls.Config{Certificates: []tls.Certificate{cert}}
	l, err := tls.Listen("tcp4", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatal(err)
	}
	port := netip.MustParseAddrPort(l.Addr().String()).Port()
	l2, err := tls.Listen("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port).String(), conf)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []net.Listener{l, l2} {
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
	return port
}

// twoAddresses answers A for every name with 127.0.0.1 and 127.0.0.2.
func twoAddresses(q dnsmessage.Message) dnsmessage.Message {
	m := aRecord("127.0.0.1", 300)(q)
	if len(m.Answers) == 1 {
		second := m.Answers[0]
		second.Body = &dnsmessage.AResource{A: [4]byte{127, 0, 0, 2}}
		m.Answers = append(m.Answers, second)
	}
	return m
}

// Scenario (#4410): on save, each encrypted server's certificate is read over the first of its transports that presents one,
// and what it covers is reported item by item: the host name and each address (resolved through the bootstrap for a name alone).
// A server that cannot be reached is not checked.
func TestTheCertificateCheckReportsWhatEachServersCertificateCovers(t *testing.T) {
	boot := newPlainServer(t, twoAddresses)
	for _, c := range []struct {
		name        string
		names, ips  []string
		host        string
		byAddress   bool
		hostCovered bool
		covered     []string
	}{
		{"the host name only", []string{"dns.test"}, nil, "dns.test", false, true, nil},
		{"the addresses only", nil, []string{"127.0.0.1", "127.0.0.2"}, "dns.test", false, false, []string{"127.0.0.1", "127.0.0.2"}},
		{"some of the addresses", nil, []string{"127.0.0.1"}, "dns.test", false, false, []string{"127.0.0.1"}},
		{"neither", []string{"other.test"}, []string{"192.0.2.1"}, "dns.test", false, false, nil},
		{"an address alone it covers", nil, []string{"127.0.0.1"}, "", true, false, []string{"127.0.0.1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cert, pool := certFor(t, c.names, c.ips...)
			port := dotOnly(t, cert)
			s := Server{Transport: Auto, Host: c.host, Addr: netip.AddrPortFrom(netip.Addr{}, port)}
			if c.byAddress {
				s.Addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
			}
			ctx, cancel := context.WithTimeout(context.Background(), watchdog)
			defer cancel()
			got := CheckCertificates(ctx, []Server{s}, []netip.AddrPort{boot.addr}, &tls.Config{RootCAs: pool}, time.Second)
			if len(got) != 1 {
				t.Fatalf("%d results for one server", len(got))
			}
			r := got[0]
			wantAddrs := []string{"127.0.0.1", "127.0.0.2"}
			if c.byAddress {
				wantAddrs = []string{"127.0.0.1"}
			}
			if !r.Checked || r.Transport != DoT || !slices.Equal(r.Addresses, wantAddrs) || r.HostCovered != c.hostCovered ||
				!slices.Equal(r.Covered, c.covered) {
				t.Errorf("%+v; want checked over DoT, addresses %v, host covered %t, addresses covered %v", r, wantAddrs, c.hostCovered,
					c.covered)
			}
		})
	}

	t.Run("unreachable", func(t *testing.T) {
		l, _ := net.Listen("tcp4", "127.0.0.1:0")
		gone := netip.MustParseAddrPort(l.Addr().String())
		_ = l.Close()
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		defer cancel()
		got := CheckCertificates(ctx, []Server{{Transport: Auto, Addr: gone}}, nil, &tls.Config{}, time.Second)
		if len(got) != 1 || got[0].Checked || got[0].Reason == "" || got[0].Transport != "" {
			t.Errorf("%+v; want one server not checked, with why", got)
		}
	})
}
