package dns

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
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

// Unbound has few TCP slots, so however many answers of one client connection are truncated at once, at most 4 upstream
// connections ask for them again; the other retries wait for one of those, and every query gets the whole TCP answer.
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
		return [][]byte{append(reply, "full-answer"...)}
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
	for range queries - 4 {
		if !r.up.next().tcp {
			t.Fatal("Unbound saw a UDP query after every query had been asked over UDP")
		}
	}
	got := map[uint16]bool{}
	for range queries {
		reply := tcpReply(t, c)
		if !bytes.HasSuffix(reply, []byte("full-answer")) {
			t.Fatalf("reply %x is not the whole TCP answer: a retry failed", reply)
		}
		got[queryID(reply)] = true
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
