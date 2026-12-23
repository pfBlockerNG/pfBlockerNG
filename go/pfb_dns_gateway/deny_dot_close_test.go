package main

import (
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// A deny that is served just as a DoT handshake completes, before the connection is served, still ends the session with
// close_notify: the deny never closes a DoT connection at the TCP level under a session that is up.
func TestADenyRightAfterTheDoTHandshakeStillEndsTheSessionWithCloseNotify(t *testing.T) {
	m := newTLSMaterial(t)
	r := newRig(t, rigConfig{acl: aclMixed})
	reached, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r.g.dotHandshaken = func() {
		once.Do(func() { close(reached) })
		<-resume
	}
	addr := r.serveDoT(m)
	raw, err := net.DialTimeout("tcp4", addr.String(), watchdog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	tap := &tapConn{Conn: raw}
	conf := m.clientConfig()
	conf.MaxVersion = tls.VersionTLS12
	c := tls.Client(tap, conf)
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reached:
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: the gateway never completed the DoT handshake")
	}

	rewriteACL(t, r, "access-control: 127.0.0.0/8 deny\n") // served while the connection is between its handshake and its first read
	close(resume)

	_ = c.SetReadDeadline(time.Now().Add(watchdog))
	if _, err := io.Copy(io.Discard, c); err != nil {
		t.Fatalf("the denied connection ended with %v, want a clean close", err)
	}
	types := recordTypes(t, tap.bytes())
	if len(types) == 0 || types[len(types)-1] != tlsAlertRecord {
		t.Fatalf("the gateway closed the denied connection after %v TLS records with no alert (content type %d) last: close_notify was not sent", types, tlsAlertRecord)
	}
}
