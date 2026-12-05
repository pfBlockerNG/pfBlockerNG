package forward

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// atOnce is context.AfterFunc on a context already done, its f run before the registration returns: the earliest its own
// goroutine can run, and the order that lost the cancellation before #4423.
func atOnce(ctx context.Context, f func()) func() bool {
	if ctx.Err() == nil {
		panic("atOnce wants a context already done")
	}
	f()
	return func() bool { return false }
}

// Scenario (#4423): an ask over UDP, and over a kept TCP connection, on a context already cancelled ends at once, even when the
// cancellation lands before the ask sets its own deadline. The server holds the query unanswered until the test ends, so the ask
// can end only through the cancellation, never through the server or the hour-long exchange timeout.
func TestAnAskOnACancelledContextEndsWithoutTheServersReply(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wire := query(t, "held.example.", dnsmessage.TypeA, false, false)
	release := make(chan struct{})

	uc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	go func() { // holds the one query it reads, then answers it
		buf := make([]byte, 65535)
		n, from, err := uc.ReadFrom(buf)
		if err != nil {
			return
		}
		<-release
		_, _ = uc.WriteTo(reply(aRecord("192.0.2.60", 60), buf[:n]), from)
	}()
	udp := &udpClient{at: netip.MustParseAddrPort(uc.LocalAddr().String()), timeout: time.Hour, afterFunc: atOnce}

	kept, server := net.Pipe() // a kept connection to a server that reads the query, holds it, and closes unanswered
	t.Cleanup(func() { _ = kept.Close() })
	go func() {
		defer server.Close()
		if _, err := readFrame(server); err == nil {
			<-release
		}
	}()
	tcp := newStream(netip.AddrPort{}, nil, time.Hour)
	tcp.afterFunc = atOnce
	tcp.idle <- kept

	asks := map[string]client{"UDP": udp, "TCP": tcp}
	ended, reaped := map[string]chan error{}, map[string]chan struct{}{}
	for name, c := range asks {
		end, done := make(chan error, 1), make(chan struct{})
		ended[name], reaped[name] = end, done
		go func() {
			defer close(done)
			_, err := c.exchange(ctx, wire)
			end <- err
		}()
	}
	t.Cleanup(func() { // runs first, on every path: the servers let the held queries go, and each ask returns before the test
		close(release)
		for name, done := range reaped {
			select {
			case <-done:
			case <-time.After(watchdog):
				t.Errorf("STUCK: the %s ask never returned once its server let the query go", name)
			}
		}
	})
	for name := range asks {
		select {
		case err := <-ended[name]:
			if err == nil {
				t.Errorf("the %s ask was answered; want it ended by the cancellation, its server holding the query", name)
			}
		case <-time.After(watchdog):
			t.Errorf("STUCK: the %s ask on a cancelled context never returned", name)
		}
	}
}
