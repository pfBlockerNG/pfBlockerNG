package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// A deny that lands during the DoQ handshake, after admission and before the connection is served, ends it
// with application error 0x3 and frees its slots. The client's certificate check holds the handshake there.
func TestADenyDuringTheDoQHandshakeEndsTheConnection(t *testing.T) {
	r, m, addr := newDoQRig(t, rigConfig{})
	conf := doqConfig(m)
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce, releaseOnce sync.Once
	letGo := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(letGo)
	conf.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error {
		enteredOnce.Do(func() { close(entered) })
		select {
		case <-release:
			return nil
		case <-time.After(watchdog):
			return errors.New("the handshake was held past the wait")
		}
	}

	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(clientAllowed)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	type dialed struct {
		conn *quic.Conn
		err  error
	}
	done := make(chan dialed, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		defer cancel()
		conn, err := quic.Dial(ctx, udp, net.UDPAddrFromAddrPort(addr), conf, &quic.Config{MaxIdleTimeout: time.Minute})
		done <- dialed{conn, err}
	}()

	select {
	case <-entered:
	case d := <-done:
		t.Fatalf("the handshake ended before the certificate check: %v", d.err)
	case <-time.After(watchdog):
		t.Fatal("the handshake never reached the certificate check")
	}
	eventually(t, "the handshake to hold a DoQ slot", func() bool {
		return r.g.doqConns.n.Load() == 1 && doqHeld(r.g, clientAllowed) == 1
	})

	rewriteACL(t, r, aclMixed+"access-control: "+clientAllowed+"/32 deny\n")
	letGo()

	var conn *quic.Conn
	select {
	case d := <-done:
		if d.err != nil {
			var ae *quic.ApplicationError
			if d.conn == nil || !errors.As(d.err, &ae) || !ae.Remote || ae.ErrorCode != rfcDoQRequestCancelled {
				t.Fatalf("DoQ connect: %v, want the connection or an application close %#x", d.err, rfcDoQRequestCancelled)
			}
		}
		conn = d.conn
	case <-time.After(watchdog):
		t.Fatal("the handshake did not finish after it was released")
	}
	if conn == nil {
		t.Fatal("DoQ connect returned no connection")
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test over") })
	select {
	case <-conn.Context().Done():
	case <-time.After(watchdog):
		t.Fatalf("still up %v after it was served (doq slots %d)", watchdog, r.g.doqConns.n.Load())
	}
	requireConnClosed(t, conn, rfcDoQRequestCancelled)
	eventually(t, "the denied connection to free its slots", func() bool {
		return r.g.doqConns.n.Load() == 0 && doqHeld(r.g, clientAllowed) == 0
	})
}
