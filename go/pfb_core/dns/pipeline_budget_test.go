package dns

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Issue #5174: a client that sends every query over one connection (a DoT stub resolver does) is not held up by a few
// slow names. Queries 1 to 8 are held at the decider; query 9, sent behind them, is answered first.
func TestAFastNameIsAnsweredWhileEightSlowOnesAreHeld(t *testing.T) {
	const slow = 8
	for _, k := range streamKinds {
		t.Run(k.name, func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed})
			held := make(chan struct{})
			release := sync.OnceFunc(func() { close(held) })
			t.Cleanup(release)
			r.autoAnswer(func(q decidedQuery) []byte {
				if queryID(q.wire) <= slow {
					<-held
				}
				return echoAnswer(q)
			})
			c := k.dial(t, r)
			for id := uint16(1); id <= slow; id++ {
				tcpSend(t, c, buildQuery(t, id, "slow.example.", true))
			}
			tcpSend(t, c, buildQuery(t, slow+1, "fast.example.", true))
			if id := queryID(tcpReply(t, c)); id != slow+1 {
				t.Fatalf("first reply is for query %d, want %d: the fast name must not wait for the slow ones", id, slow+1)
			}
			release()
			for range slow {
				tcpReply(t, c)
			}
		})
	}
}

// Every connection has 4 queries in flight of its own; the ones above that share 256 between all TCP and DoT
// connections, and one address holds at most 128 of those. With the budget used up a connection waits for its own
// queries and loses none. Two addresses send 5 x 32 queries each: 5 x 4 + 128 = 148 of each are in flight, and a third
// address, for which nothing of the 256 is left, still has its 4.
func TestQueriesAboveAConnectionsOwnFourShareABudget(t *testing.T) {
	const conns, perConn = 5, 32
	const perAddr, own = conns*4 + 128, 4
	const inFlight, total = 2*perAddr + own, 2*conns*perConn + perConn
	r := newRig(t, rigConfig{acl: aclMixed})
	tokens := make(chan struct{}, total)
	var mu sync.Mutex
	now, peak := map[string]int{}, map[string]int{} // queries at the decider, per client address
	var all, allPeak int
	r.autoAnswer(func(q decidedQuery) []byte {
		mu.Lock()
		now[q.ip]++
		all++
		peak[q.ip], allPeak = max(peak[q.ip], now[q.ip]), max(allPeak, all)
		mu.Unlock()
		<-tokens
		mu.Lock()
		now[q.ip]--
		all--
		mu.Unlock()
		return echoAnswer(q)
	})
	holds := func(ip string) int { mu.Lock(); defer mu.Unlock(); return now[ip] }

	var clients []net.Conn
	open := func(ip string) {
		c := r.tcpClient(ip)
		for id := uint16(1); id <= perConn; id++ {
			tcpSend(t, c, buildQuery(t, id, "held.example.", true))
		}
		clients = append(clients, c)
	}
	const third = "127.0.0.7" // allowed by aclMixed
	for _, ip := range []string{clientAllowed, otherClient} {
		for range conns {
			open(ip)
		}
		eventually(t, "an address to have its connections' own queries and its share of the budget in flight", func() bool { return holds(ip) == perAddr })
	}
	open(third)
	eventually(t, "a connection that gets nothing of the budget to have 4 queries in flight", func() bool { return holds(third) == own })

	// One query finishes at a time, so a query admitted over a limit would show in the peaks.
	var replies sync.WaitGroup
	var answered atomic.Int64
	for _, c := range clients {
		replies.Add(1)
		go func() {
			defer replies.Done()
			got := map[uint16]bool{}
			for range perConn {
				reply, err := readFramed(c)
				if err != nil {
					t.Errorf("a connection was answered %d of its %d queries: %v", len(got), perConn, err)
					return
				}
				got[queryID(reply)] = true
				answered.Add(1)
			}
			if len(got) != perConn {
				t.Errorf("a connection got answers to %d different queries, want %d", len(got), perConn)
			}
		}()
	}
	for n := int64(1); n <= total; n++ {
		tokens <- struct{}{}
		eventually(t, "one more query to be answered", func() bool { return answered.Load() >= n || t.Failed() })
	}
	replies.Wait()

	mu.Lock()
	defer mu.Unlock()
	if allPeak > inFlight {
		t.Errorf("%d queries were in flight at once, want at most %d", allPeak, inFlight)
	}
	for _, ip := range []string{clientAllowed, otherClient} {
		if peak[ip] > perAddr {
			t.Errorf("%s had %d queries in flight at once, want at most %d", ip, peak[ip], perAddr)
		}
	}
}

// Unbound has few TCP slots, so however many answers of one client connection are truncated at once, at most 4 upstream
// connections ask for them again; the other retries wait for one of those and every query is answered.
func TestTruncatedAnswersOfOneConnectionShareFourUpstreamConnections(t *testing.T) {
	const queries = 12
	held := make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	r := newRig(t, rigConfig{acl: aclMixed, upstream: []upstreamOption{answering(func(q seenQuery) [][]byte {
		reply := echoWithQR(q)[0]
		if !q.tcp {
			reply[2] |= 0x02
			return [][]byte{reply[:12]}
		}
		<-held
		return [][]byte{reply}
	})}})
	r.autoForward()
	c := r.tcpClient("")
	for id := uint16(1); id <= queries; id++ {
		tcpSend(t, c, buildQuery(t, id, "big.example.", true))
	}
	var udp, tcp int
	for range queries + 4 { // every query was asked over UDP, and 4 retries are held at Unbound
		if r.up.next().tcp {
			tcp++
		} else {
			udp++
		}
	}
	if udp != queries || tcp != 4 {
		t.Fatalf("Unbound saw %d UDP and %d TCP queries, want %d and 4", udp, tcp, queries)
	}
	release()
	got := map[uint16]bool{}
	for range queries {
		got[queryID(tcpReply(t, c))] = true
	}
	if len(got) != queries {
		t.Fatalf("%d different queries were answered, want %d", len(got), queries)
	}
	if conns, _ := r.up.counts(); conns != 4 {
		t.Fatalf("the retries used %d upstream TCP connections, want 4", conns)
	}
}

// readFramed is tcpReply for a goroutine other than the test's.
func readFramed(c net.Conn) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(watchdog))
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	wire := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(c, wire)
	return wire, err
}
