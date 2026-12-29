package main

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#4303): Core serves on a socket the Outpost handed over; the Outpost answering again (another reconcile) leaves that
// socket as Core polls it: its deadlines still hold. A descriptor put in blocking mode would keep Core's Accept in the kernel, past
// every deadline and every Close, so pfB-DNS could never stop.
func TestAnotherAnswerLeavesTheSocketsCoreServesPollable(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	l := newTestListeners(t, p)
	b, files, _ := l.ask(link.ListenersUp)
	var ln net.Listener
	for i, s := range b.Sockets {
		if s.Kind == "tcp" && ln == nil {
			var err error
			if ln, err = net.FileListener(files[i]); err != nil {
				t.Fatal(err)
			}
		}
		_ = files[i].Close()
	}
	if ln == nil {
		t.Fatalf("the Outpost handed over no plain DNS TCP socket: %+v", b)
	}
	defer ln.Close()
	_, again, _ := l.ask(link.Listeners)
	for _, f := range again {
		_ = f.Close()
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond))
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Accept = %v, want its deadline", err)
		}
	case <-time.After(10 * time.Second):
		if c, err := net.Dial("tcp", ln.Addr().String()); err == nil { // lets the Accept return, so the test can end
			defer c.Close()
		}
		t.Fatal("Accept ignored its deadline: the Outpost's answer put Core's socket in blocking mode")
	}
}
