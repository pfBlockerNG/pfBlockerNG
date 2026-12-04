package forward

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// CertCheck is what one server's certificate covers, as DNS General shows it after a save (#4410).
type CertCheck struct {
	Server      string    `json:"server"`
	Host        string    `json:"host,omitempty"`
	Addresses   []string  `json:"addresses"`           // the address given, or those the bootstrap resolved for the host
	Checked     bool      `json:"checked"`             // a certificate was read; false: the server could not be reached
	Failed      bool      `json:"failed"`              // a row that forces its transport: its handshake failed (Reason says why)
	Transport   Transport `json:"transport,omitempty"` // the transport whose certificate was read, or the forced one that failed
	HostCovered bool      `json:"hostCovered"`
	Covered     []string  `json:"covered,omitempty"` // the addresses the certificate covers
	Reason      string    `json:"reason,omitempty"`  // why it was not checked, or why its chain is not trusted
}

// CheckCertificates reads each server's certificate, the servers at once, each over the first of its own transports that
// presents one (handshakes at the first address, all transports at once, each bounded by timeout), and reports what it covers.
// Nothing is asked: a handshake is all it takes. ctx bounds the whole check.
func CheckCertificates(ctx context.Context, servers []Server, bootstrap []netip.AddrPort, conf *tls.Config, timeout time.Duration) []CertCheck {
	r := &Router{cfg: Config{Bootstrap: bootstrap, Timeout: timeout}, tls: conf}
	out := make([]CertCheck, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Go(func() { out[i] = r.checkCertificate(ctx, s) })
	}
	wg.Wait()
	return out
}

func (r *Router) checkCertificate(ctx context.Context, s Server) CertCheck {
	c := CertCheck{Server: s.String(), Host: s.Host, Addresses: []string{}}
	addrs := []netip.Addr{s.Addr.Addr()}
	if !s.Addr.Addr().IsValid() {
		addrs, _ = r.bootstrap(ctx, s.Host)
	}
	for _, a := range addrs {
		c.Addresses = append(c.Addresses, a.String())
	}
	if len(addrs) == 0 {
		c.Reason = "the bootstrap servers did not resolve " + s.Host
		return c
	}
	order := s.Transport.order()
	certs := make([][]*x509.Certificate, len(order))
	errs := make([]error, len(order))
	var wg sync.WaitGroup
	for i, t := range order {
		wg.Go(func() {
			ts := s
			ts.Transport = t
			certs[i], errs[i] = r.handshake(ctx, ts, addrs[0])
		})
	}
	wg.Wait()
	for i, chain := range certs {
		if chain == nil {
			continue
		}
		c.Checked, c.Transport = true, order[i]
		leaf := chain[0]
		inter := x509.NewCertPool()
		for _, ic := range chain[1:] {
			inter.AddCert(ic)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: r.tls.RootCAs, Intermediates: inter}); err != nil {
			c.Reason = err.Error() // an untrusted chain covers nothing
			return c
		}
		c.HostCovered = s.Host != "" && leaf.VerifyHostname(s.Host) == nil
		for _, a := range c.Addresses {
			if leaf.VerifyHostname(a) == nil {
				c.Covered = append(c.Covered, a)
			}
		}
		return c
	}
	c.Reason = errors.Join(errs...).Error()
	if s.Transport != Auto {
		c.Failed, c.Transport = true, s.Transport
	}
	return c
}

// handshake is the chain s presents at a over its transport (TLS for DoT and DoH2, QUIC for DoQ and DoH3), unverified.
func (r *Router) handshake(ctx context.Context, s Server, a netip.Addr) ([]*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	conf := r.tls.Clone()
	conf.InsecureSkipVerify = true // the chain is read here and verified by the caller, which reports what it covers
	conf.ServerName = s.Host
	at := s.endpoint(a)
	switch s.Transport {
	case DoQ, DoH3:
		conf.NextProtos = []string{map[Transport]string{DoQ: "doq", DoH3: "h3"}[s.Transport]}
		conn, err := quic.DialAddr(ctx, at.String(), conf, nil)
		if err != nil {
			return nil, prefixed(s.Transport, err)
		}
		defer conn.CloseWithError(0, "")
		return conn.ConnectionState().TLS.PeerCertificates, nil
	}
	if s.Transport == DoH2 {
		conf.NextProtos = []string{"h2"}
	}
	conn, err := (&tls.Dialer{NetDialer: &net.Dialer{}, Config: conf}).DialContext(ctx, "tcp", at.String())
	if err != nil {
		return nil, prefixed(s.Transport, err)
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	if s.Transport == DoH2 && st.NegotiatedProtocol != "h2" {
		return nil, prefixed(s.Transport, errors.New("the server does not speak HTTP/2"))
	}
	return st.PeerCertificates, nil
}

func prefixed(t Transport, err error) error {
	return errors.New(string(t) + ": " + strings.TrimSpace(err.Error()))
}
