package forward

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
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
