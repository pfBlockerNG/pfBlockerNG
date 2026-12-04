package forward

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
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

// CheckCertificates reads each server's certificates, the servers at once: at each of its addresses, over the first of its own
// transports that presents one (all addresses and transports at once, each handshake bounded by timeout), and reports what they
// cover: an address is judged by the certificate read there, the host name by any of them.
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
	type read struct {
		chains [][]*x509.Certificate // per transport of order
		errs   []error
	}
	reads := make([]read, len(addrs))
	var wg sync.WaitGroup
	for ai, a := range addrs { // every address, all its transports at once
		reads[ai] = read{make([][]*x509.Certificate, len(order)), make([]error, len(order))}
		for ti, t := range order {
			wg.Go(func() {
				ts := s
				ts.Transport = t
				reads[ai].chains[ti], reads[ai].errs[ti] = r.handshake(ctx, ts, a)
			})
		}
	}
	wg.Wait()
	var errs, untrusted []error
	for ai, a := range addrs { // each address is judged by the certificate read there, over the first of its transports
		ti := slices.IndexFunc(reads[ai].chains, func(chain []*x509.Certificate) bool { return chain != nil })
		if ti < 0 {
			errs = append(errs, reads[ai].errs...)
			continue
		}
		chain := reads[ai].chains[ti]
		if !c.Checked {
			c.Checked, c.Transport = true, order[ti]
		}
		inter := x509.NewCertPool()
		for _, ic := range chain[1:] {
			inter.AddCert(ic)
		}
		leaf := chain[0]
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: r.tls.RootCAs, Intermediates: inter}); err != nil {
			untrusted = append(untrusted, err) // an untrusted chain covers nothing
			continue
		}
		c.HostCovered = c.HostCovered || s.Host != "" && leaf.VerifyHostname(s.Host) == nil
		if leaf.VerifyHostname(a.String()) == nil {
			c.Covered = append(c.Covered, a.String())
		}
	}
	switch {
	case len(untrusted) > 0:
		c.Reason = errors.Join(untrusted...).Error()
	case !c.Checked:
		c.Reason = errors.Join(errs...).Error()
		if s.Transport != Auto {
			c.Failed, c.Transport = true, s.Transport
		}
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
