package dns

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"sync/atomic"
)

// What DoT, DoH and DoQ serve is one certificate chain and its private key. With the Outpost, it reads the PEM file pfBlockerNG
// writes (pfb_dns_proxy_certificate_export(), docs/misc/dns-gateway-transports.md) as root and hands its content with each answer
// to the gateway's Up (#4303), so the key does not have to be readable by the user Core runs as. Without it (#4740) Core reads the
// file --dns-tls-pem names itself, at each Up. A certificate that differs from the last one handed replaces it for the handshakes
// that follow; one that does not parse, key included, is reported and the previous certificate stays. A connection that is open
// keeps the certificate it was set up with. So a renewal needs no restart and fails no handshake.

const defaultDoTPort = 853

const noCertificate = "no TLS certificate is loaded"

// certStore is the certificate the transports serve.
type certStore struct {
	logf    func(format string, args ...any)
	cert    atomic.Pointer[tls.Certificate] // nil until an Up hands a usable one
	missing string                          // why the start had none (the status's reason while cert is nil)
	last    []byte                          // the PEM the latest Up handed, usable or not; only the Gateway's goroutine uses it
}

// newCertStore is the store of the certificate pem the start was handed. When there is none (why says so) or it is unusable,
// the store starts empty and the reason is logged once: every handshake fails until a later Up hands a usable one.
func newCertStore(pem []byte, why string, logf func(format string, args ...any)) *certStore {
	s := &certStore{logf: logf, last: pem}
	if len(pem) == 0 {
		why = cmp.Or(why, "no certificate was handed over")
	} else if cert, err := parseCertPEM(pem); err != nil {
		why = err.Error()
	} else {
		s.cert.Store(cert)
		return s
	}
	s.missing = fmt.Sprintf("TLS certificate not loaded: %s; DoT, DoH and DoQ handshakes fail until a usable one is handed over", why)
	logf("%s", s.missing)
	return s
}

// parseCertPEM is the certificate chain and key of one PEM text, the certificate first and its key somewhere in it. The key
// has to belong to the certificate, and an encrypted key is refused (a daemon cannot be asked for a passphrase).
func parseCertPEM(raw []byte) (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return nil, fmt.Errorf("cannot load the certificate and key: %w", err)
	}
	return &cert, nil
}

// renew serves pem from the next handshake on when it differs from the last one handed; one that does not parse, or whose key
// is not the certificate's, changes nothing and is reported once. None (the Binder could not read it) keeps what is served.
func (s *certStore) renew(pem []byte) {
	if s == nil || len(pem) == 0 || bytes.Equal(pem, s.last) {
		return
	}
	s.last = pem
	cert, err := parseCertPEM(pem)
	if err != nil {
		s.logf("TLS certificate not replaced: %v; keeping the previous one", err)
		return
	}
	s.cert.Store(cert)
	s.logf("TLS certificate replaced")
}

// reason is the cause of a file error without the operation and the path, which the caller names.
func reason(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// getCertificate is tls.Config.GetCertificate.
func (s *certStore) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if cert := s.cert.Load(); cert != nil {
		return cert, nil
	}
	return nil, errors.New(noCertificate)
}

// dot is the TLS 1.2+ configuration of DoT.
func (s *certStore) dot() *tls.Config {
	return &tls.Config{GetCertificate: s.getCertificate, MinVersion: tls.VersionTLS12}
}

// doh is the TLS 1.2+ configuration of DoH, HTTP/2 preferred.
func (s *certStore) doh() *tls.Config {
	return &tls.Config{GetCertificate: s.getCertificate, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
}

// doq is the TLS 1.3 configuration of DoQ (RFC 9250 4.1: ALPN "doq").
func (s *certStore) doq() *tls.Config {
	return &tls.Config{GetCertificate: s.getCertificate, MinVersion: tls.VersionTLS13, NextProtos: []string{"doq"}}
}
