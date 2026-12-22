package dns

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// dialDoQPinging connects with a keepalive far shorter than the gateway's idle limit: a client with nothing else to send
// sends PINGs, which reset QUIC's idle timer on both ends.
func dialDoQPinging(t *testing.T, addr netip.AddrPort, m tlsMaterial) *doqClient {
	t.Helper()
	conn, err := tryDialDoQWith(t, addr, doqConfig(m), clientAllowed,
		&quic.Config{MaxIdleTimeout: time.Minute, KeepAlivePeriod: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("DoQ connect: %v", err)
	}
	return &doqClient{t: t, conn: conn}
}

// requireClosedWithin fails unless the gateway closes the connection with DOQ_NO_ERROR within limit; it returns when it
// did.
func requireClosedWithin(t *testing.T, c *doqClient, limit time.Duration, what string) time.Time {
	t.Helper()
	select {
	case <-c.conn.Context().Done():
		closed := time.Now()
		var app *quic.ApplicationError
		if err := context.Cause(c.conn.Context()); !errors.As(err, &app) || !app.Remote || app.ErrorCode != doqNoError {
			t.Fatalf("%s: the DoQ connection ended with %v, want the gateway's DOQ_NO_ERROR", what, err)
		}
		return closed
	case <-time.After(limit):
		t.Fatalf("%s: the DoQ connection is still open after %s", what, limit)
		return time.Time{}
	}
}

// #5250: a DoQ connection whose client sends PINGs and opens no stream is closed once the idle limit (tcpIdle, as for
// TCP and DoT) passes, and gives its connection slot back. A slot kept by PINGs is one a client the ACL denied after it
// connected could keep, and one client can hold all 128 of them. QUIC's own idle timeout is 30 s, longer than the
// waits below, so a gateway that leaves the connection to it fails here.
func TestADoQConnectionThatOpensNoStreamIsClosedAfterTheIdleLimitWhateverItSends(t *testing.T) {
	const idle = 400 * time.Millisecond
	r, m, addr := newDoQRig(t, rigConfig{tcpIdle: idle})
	r.autoAnswer(echoAnswer)

	t.Run("never asks anything", func(t *testing.T) {
		c := dialDoQPinging(t, addr, m)
		requireClosedWithin(t, c, 3*time.Second, "a connection that only sends PINGs")
		eventually(t, "the idle connection's slot to be freed", func() bool { return r.g.doqConns.n.Load() == 0 })
	})

	t.Run("asks, then only pings", func(t *testing.T) {
		c := dialDoQPinging(t, addr, m)
		// Queries reset the limit, as they do on TCP: 6 queries a quarter of the limit apart span 1.5 limits.
		for i := range 6 {
			c.query(doqQuery(t, "keep.example."))
			time.Sleep(idle / 4)
			if c.conn.Context().Err() != nil {
				t.Fatalf("a connection that asked something every %s was closed after query %d; only one idle for %s is", idle/4, i+1, idle)
			}
		}
		requireClosedWithin(t, c, 3*time.Second, "a connection that only sends PINGs after its last query")
		eventually(t, "the idle connection's slot to be freed", func() bool { return r.g.doqConns.n.Load() == 0 })
	})
}

// A query still being answered when the idle limit passes is answered, and the limit then starts again from that
// answer: a close soon after it would discard the reply while it may still be unsent, as quic-go's CloseWithError
// drops unsent stream data. The answer is released off any multiple of the limit, so a gateway that keeps counting in
// limits from an earlier point closes well before a whole limit after the reply.
// A quick query answered meanwhile ends its own stream while the slow one is still open, which must not start the limit.
func TestADoQQueryStillBeingAnsweredWhenTheIdleLimitPassesIsAnswered(t *testing.T) {
	const idle = 300 * time.Millisecond
	r, m, addr := newDoQRig(t, rigConfig{tcpIdle: idle})
	held := make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	t.Cleanup(release) // a failure before the release below must not leave the answer held
	r.autoAnswer(func(q decidedQuery) []byte {
		if bytes.Contains(q.wire, []byte("slow")) {
			<-held
		}
		return echoAnswer(q)
	})
	c := dialDoQ(t, addr, m, clientAllowed)
	query := doqQuery(t, "slow.example.")
	s := c.stream()
	sendDoQ(t, s, query)
	_ = r.nextQuery()
	c.query(doqQuery(t, "quick.example."))
	time.Sleep(15 * idle / 4)
	release()
	data, err := readDoQ(t, s)
	answered := time.Now()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("the slow query's stream ended with %v, want its reply and a FIN", err)
	}
	if reply, want := unframe(t, data), withID0(echoWithQR(seenQuery{wire: query})[0]); !bytes.Equal(reply, want) {
		t.Fatalf("reply %x, want the decider's answer with Message ID 0: %x", reply, want)
	}
	closed := requireClosedWithin(t, c, 3*time.Second, "a connection idle since its last reply")
	if gap := closed.Sub(answered); gap < idle/2 {
		t.Fatalf("the connection closed %s after its last reply, want about the %s idle limit counted from it", gap, idle)
	}
}

// Once the idle timer's callback has started, Stop cannot take the close back: a stream accepted after that would have
// its reply dropped by the close, so it is not admitted.
func TestADoQStreamAcceptedAfterTheIdleCloseStartedIsNotAdmitted(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	streams := &doqStreams{idle: time.AfterFunc(0, func() {
		close(started)
		<-release // the close is under way and has not reached the connection yet
	})}
	<-started
	if streams.begin() || streams.open != 0 {
		t.Fatalf("a stream was admitted (%d open) after the idle close had started, want it refused", streams.open)
	}
}

// The idle timer ends with its connection, or it would keep the dead connection in memory for a whole limit, outside the
// connection cap. A stream can end after its connection did, when a client leaves while its query is being answered: that
// must not start the timer again.
func TestADoQConnectionsIdleTimerEndsWithIt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stream bool
	}{{"no stream open", false}, {"a stream ends later", true}} {
		t.Run(tc.name, func(t *testing.T) {
			streams := &doqStreams{limit: time.Hour, idle: time.AfterFunc(time.Hour, func() {})}
			if tc.stream && !streams.begin() {
				t.Fatal("the first stream was refused")
			}
			streams.stop()
			if tc.stream {
				streams.end()
			}
			if streams.idle.Stop() {
				t.Fatal("the idle timer still runs after the connection ended")
			}
		})
	}
}
