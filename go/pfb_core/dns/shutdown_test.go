package dns

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

// Stopping cancels, it does not drain: a query in flight is answered with a SERVFAIL, and the
// reply Unbound sends afterwards, which the decider never approved, reaches nobody. The decider here answers a forward that
// stopping cancelled with SERVFAIL, as the real one does (decider.Frontend.unchanged): a decider that drops gets no reply.
func TestStopAnswersWhatIsInFlightWithServfailNeverWithUnboundsReply(t *testing.T) {
	for _, k := range streamKinds {
		t.Run(k.name, func(t *testing.T) {
			held := make(chan struct{})
			release := sync.OnceFunc(func() { close(held) })
			t.Cleanup(release)
			r := newRig(t, rigConfig{acl: aclMixed, upstream: []upstreamOption{answering(func(q seenQuery) [][]byte {
				<-held
				return echoWithQR(q)
			})}})
			r.p.mu.Lock()
			r.p.auto = func(tq transportQuery, fwd func([]byte) []byte) []byte {
				r.queries <- decidedQuery{id: tq.id, ip: tq.ip, wire: tq.wire}
				if reply := fwd(tq.wire); reply != nil {
					return reply
				}
				return buildServfail(tq.wire)
			}
			r.p.mu.Unlock()
			c := k.dial(t, r)
			query := buildQuery(t, 7, "inflight.example.", true)
			tcpSend(t, c, query)
			r.up.next() // Unbound has the query and holds its answer
			r.g.stop()
			release() // too late: nobody is waiting for it

			reply := tcpReply(t, c)
			servfailFor(t, reply)
			if queryID(reply) != 7 {
				t.Fatalf("SERVFAIL is for query %d, want 7", queryID(reply))
			}
			if bytes.Equal(reply, echoWithQR(seenQuery{wire: query})[0]) {
				t.Fatal("the client got Unbound's reply, which the decider never approved")
			}
			requireTCPClosed(t, c)
		})
	}
}

// stop() waits for the DoH requests still being served, not only for the listener's goroutine: an http.Server does not
// wait for its handlers when it is closed. The handler here is held in the decider, which nothing can interrupt, so it
// can only finish when the test lets it.
func TestStopWaitsForADoHHandlerThatIsStillRunning(t *testing.T) {
	m := newTLSMaterial(t)
	r := newRig(t, rigConfig{acl: aclMixed})
	held := make(chan struct{})
	r.autoAnswer(func(q decidedQuery) []byte { <-held; return echoAnswer(q) })
	r.g.stopBound = time.Hour // this test lets the handler go itself
	addr := r.serveDoH(m)
	c := newDoHClient(t, addr, m, dohOptions{})
	var unlock = sync.OnceFunc(func() { close(held) })
	t.Cleanup(unlock) // before the rig's own cleanup: its stop() must not wait for this handler forever

	req := c.post(dohPath, dohMediaType, buildQuery(t, 1, "held.example.", true))
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		if resp, err := c.http.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	eventually(t, "the DoH query to be in flight", func() bool { return r.g.muxQueries.inFlight() == 1 })
	stopped := make(chan struct{})
	go func() { r.g.stop(); close(stopped) }()
	select {
	case <-gone: // stop() closed the connection, so it is past its listeners and is waiting for what still runs
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: stop() never closed the DoH connection")
	}
	select {
	case <-stopped:
		t.Fatal("stop() returned while a DoH handler was still running")
	default:
	}
	unlock()
	waitClosed(t, stopped, "stop() to return once the handler finished")
	if n := r.g.muxQueries.inFlight(); n != 0 {
		t.Fatalf("stop() returned with %d DoH handlers still running", n)
	}
}
