package dns

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// chainStore is a store started with a file as pfBlockerNG writes it for a certificate below an intermediate CA below a
// root CA, which the Outpost hands over: the certificate, the intermediate, the root (nearest first), then the key.
func chainStore(t *testing.T) (store *certStore, leaf, mid, root *pki) {
	t.Helper()
	root = newPKI(t, nil, "chain root", true)
	mid = newPKI(t, root, "chain intermediate", true)
	leaf = newPKI(t, mid, "localhost", false)
	store = storeOf(t, chainPEM(t, leaf, mid, root))
	return store, leaf, mid, root
}

// storeOf is a store whose start was handed content, which must load.
func storeOf(t *testing.T, content []byte) *certStore {
	t.Helper()
	store := newCertStore(content, "", func(string, ...any) {})
	if store.cert.Load() == nil {
		t.Fatalf("the certificate handed over did not load: %s", store.missing.Message)
	}
	return store
}

// The certificate, then each CA up its chain, exactly as the file holds them (pfBlockerNG writes nearest first).
func TestCertificateChainIsServedAsTheFileHoldsIt(t *testing.T) {
	store, leaf, mid, root := chainStore(t)
	want := [][]byte{leaf.der, mid.der, root.der}
	got := store.cert.Load().Certificate
	if len(got) != len(want) {
		t.Fatalf("chain length: got %d certificates, want %d (leaf, intermediate, root)", len(got), len(want))
	}
	for i, der := range want {
		if !bytes.Equal(got[i], der) {
			t.Fatalf("certificate %d of the chain is not the expected one (want order leaf, intermediate, root)", i)
		}
	}
}

// Every way the certificate handed at start can be unusable leaves the store empty, and its reason is what the status shows.
func TestAnUnusableCertificateAtStartLeavesTheStoreEmptyWithTheReason(t *testing.T) {
	leaf, other := newPKI(t, nil, "localhost", false), newPKI(t, nil, "localhost", false)
	legacyEncrypted := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"},
		Bytes: bytes.Repeat([]byte{7}, 32),
	})
	pkcs8Encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: bytes.Repeat([]byte{7}, 64)})
	whole := chainPEM(t, leaf)
	cases := []struct {
		name    string
		content []byte
		why     string // the Binder's reason when it hands none
		want    string
	}{
		{"none handed, no reason", nil, "", "no certificate was handed over"},
		{"none handed: the Outpost could not read the file", nil, "/x/tls.pem: cannot read: permission denied", "/x/tls.pem: cannot read: permission denied"},
		{"no PEM text", []byte("hello\n"), "", "cannot load the certificate and key"},
		{"certificate without a key", leaf.certPEM(), "", "cannot load the certificate and key"},
		{"key without a certificate", leaf.keyPEM(t), "", "cannot load the certificate and key"},
		{"key of another certificate", append(leaf.certPEM(), other.keyPEM(t)...), "", "does not match"},
		{"truncated file", whole[:len(whole)/2], "", "cannot load the certificate and key"},
		{"key encrypted (traditional PEM)", append(leaf.certPEM(), legacyEncrypted...), "", "cannot load the certificate and key"},
		{"key encrypted (PKCS#8)", append(leaf.certPEM(), pkcs8Encrypted...), "", "cannot load the certificate and key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logs := &capture{}
			store := newCertStore(c.content, c.why, logs.logf)
			if store.cert.Load() != nil {
				t.Fatal("the store serves a certificate, want none")
			}
			if !strings.HasPrefix(store.missing.Message, "TLS certificate not loaded: ") || !strings.Contains(store.missing.Message, c.want) {
				t.Fatalf("the store says %q, want a reason with %q", store.missing.Message, c.want)
			}
			if logs.text() != store.missing.Message {
				t.Fatalf("logged %q, want the reason once", logs.text())
			}
		})
	}
}

// PKCS#8, PKCS#1 and SEC1 private keys all load.
func TestPrivateKeyEncodingsLoad(t *testing.T) {
	pkcs8 := newPKI(t, nil, "localhost", false)
	rsaLeaf, rsaPEM := rsaPKCS1PEM(t)
	ecLeaf, ecPEM := ecSEC1PEM(t)
	cases := []struct {
		name string
		leaf *pki
		key  []byte
	}{{"PKCS#8", pkcs8, pkcs8.keyPEM(t)}, {"PKCS#1 RSA", rsaLeaf, rsaPEM}, {"SEC1 EC", ecLeaf, ecPEM}}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store := storeOf(t, append(c.leaf.certPEM(), c.key...))
			if got := store.cert.Load().Certificate; len(got) != 1 || !bytes.Equal(got[0], c.leaf.der) {
				t.Fatalf("the loaded certificate is not the one in the file")
			}
		})
	}
}

// DoT and DoH speak TLS 1.2 or later; DoQ is TLS 1.3 with ALPN doq; DoH offers HTTP/2 first. All three take the
// certificate from the store at each handshake, not once.
func TestTLSConfigsPerTransport(t *testing.T) {
	m := newTLSMaterial(t)
	dot, doh, doq := m.certs.dot(), m.certs.doh(), m.certs.doq()
	if dot.MinVersion != tls.VersionTLS12 || doh.MinVersion != tls.VersionTLS12 {
		t.Fatalf("DoT/DoH minimum TLS version: got %#x/%#x, want %#x", dot.MinVersion, doh.MinVersion, tls.VersionTLS12)
	}
	if doq.MinVersion != tls.VersionTLS13 {
		t.Fatalf("DoQ minimum TLS version: got %#x, want %#x", doq.MinVersion, tls.VersionTLS13)
	}
	if got := strings.Join(doh.NextProtos, ","); got != "h2,http/1.1" {
		t.Fatalf("DoH ALPN: got %q, want h2,http/1.1", got)
	}
	if got := strings.Join(doq.NextProtos, ","); got != "doq" {
		t.Fatalf("DoQ ALPN: got %q, want doq", got)
	}
	for name, c := range map[string]*tls.Config{"DoT": dot, "DoH": doh, "DoQ": doq} {
		if c.GetCertificate == nil || len(c.Certificates) != 0 {
			t.Fatalf("%s must serve through GetCertificate alone, so that a renewal reaches the next handshake", name)
		}
	}
}

// --- one certificate at start, the rest handed with later Ups ---

// A renewal handed with a later Up replaces what is served; the same certificate handed again, and an Up that hands none (the
// Outpost could not read the file), change nothing and log nothing.
func TestARenewalReplacesTheCertificateAndARepeatOrNoneChangesNothing(t *testing.T) {
	root := newPKI(t, nil, "renew root", true)
	first, second := newPKI(t, root, "localhost", false), newPKI(t, root, "localhost", false)
	logs := &capture{}
	store := newCertStore(chainPEM(t, first), "", logs.logf)
	serves := func(want *pki, when string) {
		t.Helper()
		if cert := store.cert.Load(); cert == nil || !bytes.Equal(cert.Certificate[0], want.der) {
			t.Fatalf("%s: the store does not serve serial %v; log:\n%s", when, want.cert.SerialNumber, logs.text())
		}
	}
	store.renew(chainPEM(t, first))
	store.renew(nil)
	serves(first, "after the same certificate and none")
	if logs.text() != "" {
		t.Fatalf("a repeat or none logged %q, want nothing", logs.text())
	}
	store.renew(chainPEM(t, second))
	serves(second, "after the renewal")
	if logs.text() != "TLS certificate replaced" {
		t.Fatalf("logged %q, want the replacement once", logs.text())
	}
}

// A store with no certificate fails every handshake and says why.
func TestAnEmptyStoreFailsEveryHandshakeWithAReason(t *testing.T) {
	store := newCertStore(nil, "", func(string, ...any) {})
	cert, err := store.getCertificate(nil)
	if cert != nil || err == nil || !strings.Contains(err.Error(), "no TLS certificate") {
		t.Fatalf("got %v, %v; want no certificate and the reason", cert, err)
	}
}

// Handshakes on every transport share one store: a renewal while they run never hands out nothing or a mixture.
func TestHandshakesDuringRenewalsGetOneCertificateOrTheOther(t *testing.T) {
	root := newPKI(t, nil, "race root", true)
	first, second := newPKI(t, root, "localhost", false), newPKI(t, root, "localhost", false)
	store := storeOf(t, chainPEM(t, first))
	firstPEM, secondPEM := chainPEM(t, first), chainPEM(t, second)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var bad atomic.Int64
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				cert, err := store.getCertificate(nil)
				if err != nil || cert == nil || len(cert.Certificate) != 1 ||
					(!bytes.Equal(cert.Certificate[0], first.der) && !bytes.Equal(cert.Certificate[0], second.der)) {
					bad.Add(1)
				}
			}
		})
	}
	for i := range 200 {
		pem := firstPEM
		if i%2 == 0 {
			pem = secondPEM
		}
		store.renew(pem)
	}
	close(stop)
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d handshakes got no certificate or one that was never handed over", n)
	}
}

// With no certificate every transport refuses the handshake; once one is handed over the very next handshake is served, on
// the listeners that were there all along.
func TestAnEmptyStoreRefusesTheHandshakeOnEveryTransportUntilACertificateIsHanded(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	r.autoAnswer(echoAnswer)
	root := newPKI(t, nil, "empty root", true)
	m := tlsMaterial{certs: newCertStore(nil, "", r.logs.logf), pool: root.pool()}
	dot, doh, doq := r.serveDoT(m), r.serveDoH(m), r.serveDoQ(m)
	handshakes := func() (dotErr, dohErr, doqErr error) {
		for _, c := range []struct {
			addr netip.AddrPort
			err  *error
		}{{dot, &dotErr}, {doh, &dohErr}} {
			raw, err := net.DialTimeout("tcp4", c.addr.String(), watchdog)
			if err != nil {
				t.Fatal(err)
			}
			*c.err = tlsClientHandshake(raw, m)
			_ = raw.Close()
		}
		conn, err := tryDialDoQ(t, doq, doqConfig(m), "")
		if err == nil {
			_ = conn.CloseWithError(0, "")
		}
		return dotErr, dohErr, err
	}
	if a, b, c := handshakes(); a == nil || b == nil || c == nil {
		t.Fatalf("a handshake with no certificate loaded was accepted: DoT %v, DoH %v, DoQ %v", a, b, c)
	}
	m.certs.renew(chainPEM(t, newPKI(t, root, "localhost", false)))
	if a, b, c := handshakes(); a != nil || b != nil || c != nil {
		t.Fatalf("the first handshake after the renewal failed: DoT %v, DoH %v, DoQ %v", a, b, c)
	}
}
