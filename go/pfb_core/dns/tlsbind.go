package dns

import "net"

// tlsListeners are the DoT, DoH and DoQ sockets the Binder handed over; serving starts later.
type tlsListeners struct {
	certs    *certStore
	dot, doh []*net.TCPListener
	doq      []*net.UDPConn
}

// port443 is the port DoHListen443 is bound on, which DDR counts as 443, for both families.
func (c config) port443() int {
	if c.doh443Port != 0 {
		return c.doh443Port
	}
	return ddrDoHPort
}

// newTLSListeners loads the certificate h hands for the TLS transports cfg asks for, and takes their handed sockets. When it is
// unusable or absent the reason is logged once and the store starts empty: the listeners serve, handshakes fail, and the first
// usable certificate a later Up hands is served with no restart (plain DNS is unaffected either way: a broken certificate must
// not take :53 down). nil when no transport is requested.
func newTLSListeners(cfg config, dot, doh []*net.TCPListener, doq []*net.UDPConn, h Handed, logf func(format string, args ...any)) *tlsListeners {
	if len(cfg.dotListen)+len(cfg.dotListen853)+len(cfg.dohListen)+len(cfg.dohListen443)+len(cfg.doqListen)+len(cfg.doqListen853) == 0 {
		(&tlsListeners{dot: dot, doh: doh, doq: doq}).close()
		return nil
	}
	return &tlsListeners{certs: newCertStore(h.Cert, h.CertErr, logf), dot: dot, doh: doh, doq: doq}
}

func (t *tlsListeners) close() {
	if t == nil {
		return
	}
	for _, ln := range t.dot {
		_ = ln.Close()
	}
	for _, ln := range t.doh {
		_ = ln.Close()
	}
	for _, ln := range t.doq {
		_ = ln.Close()
	}
}

// report logs one readiness line per bound listener: `listening dot|doh|doq <host>:<port>`.
func (t *tlsListeners) report(logf func(format string, args ...any)) {
	if t == nil {
		return
	}
	for _, ln := range t.dot {
		logf("listening dot %s", ln.Addr())
	}
	for _, ln := range t.doh {
		logf("listening doh %s", ln.Addr())
	}
	for _, ln := range t.doq {
		logf("listening doq %s", ln.LocalAddr())
	}
}

// serve starts answering on every bound TLS listener and records each in set, where the control socket's remove finds it.
func (t *tlsListeners) serve(set *listenerSet) {
	if t == nil {
		return
	}
	for _, ln := range t.dot {
		set.track("dot", ln.Addr().(*net.TCPAddr).AddrPort(), set.g.serveDoT(ln, t.certs.dot()))
	}
	for _, ln := range t.doh {
		set.track("doh", ln.Addr().(*net.TCPAddr).AddrPort(), set.g.serveDoH(ln, t.certs.doh(), set.trusted))
	}
	for _, ln := range t.doq {
		if closeNow, err := set.g.serveDoQ(ln, t.certs.doq()); err == nil { // serveDoQ has logged what failed
			set.track("doq", ln.LocalAddr().(*net.UDPAddr).AddrPort(), closeNow)
		}
	}
}
