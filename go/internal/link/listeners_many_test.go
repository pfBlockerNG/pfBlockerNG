package link

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// An answer may hold more sockets than one message carries descriptors (Linux passes at most 253): Core gets every one, in order.
func TestAnAnswerHandsOverMoreSocketsThanOneMessageCarries(t *testing.T) {
	outpost, core := coreEnd(t)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	const n = 300
	var b Bound
	var files []*os.File
	for range n {
		f, err := udp.File()
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		b.Sockets = append(b.Sockets, Socket{"doq", udp.LocalAddr().String()})
	}
	answered := make(chan error, 1)
	go func() {
		defer closeAll(files)
		_, ctrl, _, err := ReadJob(outpost)
		if err == nil {
			err = WriteBound(ctrl, b, files)
			_ = ctrl.Close()
		}
		answered <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, fds, err := Ask(ctx, core, ListenersUp)
	if werr := <-answered; werr != nil {
		t.Fatalf("WriteBound: %v", werr)
	}
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	defer closeAll(fds)
	if len(got.Sockets) != n || len(fds) != n {
		t.Errorf("got %d sockets and %d descriptors, want %d of each", len(got.Sockets), len(fds), n)
	}
}

// Core's wait for an answer ends when its context does, even with no deadline: a newer Config interrupts a boot that waits.
func TestAskEndsWhenItsContextIsCancelled(t *testing.T) {
	outpost, core := coreEnd(t)
	read := make(chan error, 1)
	go func() {
		_, ctrl, _, err := ReadJob(outpost) // read, never answered
		if err == nil {
			t.Cleanup(func() { _ = ctrl.Close() })
		}
		read <- err
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := Ask(ctx, core, ListenersUp)
		done <- err
	}()
	select {
	case err := <-read: // the request is the Outpost's: Ask waits for its answer
		if err != nil {
			t.Fatalf("ReadJob: %v", err)
		}
	case err := <-done:
		t.Fatalf("Ask = %v before its context was cancelled, want it to wait for the answer", err)
	case <-time.After(10 * time.Second):
		t.Fatal("STUCK/ENVIRONMENT: the Outpost never read the request")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Ask = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Ask still waits 10 s after its context was cancelled")
	}
}
