package main

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"
)

// Unbound has few TCP slots (incoming-num-tcp, 10 per thread by default), so one client address has at most 4 upstream
// TCP connections open at once, over all its connections and transports. A truncated answer over that waits for one of
// them to end and is then fetched; another address does not wait.
const upstreamTCPShare = 4

// heldTCP is a fake Unbound that truncates every answer over UDP and holds the TCP answers for the name "held" until
// their token arrives. It records how many of those it had at once.
type heldTCP struct {
	tokens chan struct{}

	mu        sync.Mutex
	now, peak int
	asked     int // queries for "held" seen over UDP
}

func (h *heldTCP) answer(q seenQuery) [][]byte {
	held := bytes.Contains(q.wire, []byte("held"))
	reply := echoWithQR(q)[0]
	if !q.tcp {
		if held {
			h.count(&h.asked, 1)
		}
		reply[2] |= 0x02
		return [][]byte{reply}
	}
	if held {
		h.count(&h.now, 1)
		<-h.tokens
		h.count(&h.now, -1)
	}
	return [][]byte{append(reply, "full-answer"...)}
}

func (h *heldTCP) count(n *int, by int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	*n += by
	h.peak = max(h.peak, h.now)
}

func (h *heldTCP) read(n *int) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return *n
}

// askLarge sends n queries for "held" from source, in the way of one transport, and returns their replies in any order.
var askLarge = map[string]func(t *testing.T, r *rig, source string, n int) <-chan []byte{
	"tcp": func(t *testing.T, r *rig, source string, n int) <-chan []byte {
		replies := make(chan []byte, n)
		for sent := 0; sent < n; sent += connPipeline { // one connection has at most connPipeline queries in flight
			c := r.tcpClient(source)
			for i := range connPipeline {
				tcpSend(t, c, buildQuery(t, uint16(sent+i+1), "held.example.", true))
			}
			go func() {
				for range connPipeline {
					var size [2]byte
					if _, err := io.ReadFull(c, size[:]); err != nil {
						return
					}
					reply := make([]byte, int(size[0])<<8|int(size[1]))
					if _, err := io.ReadFull(c, reply); err != nil {
						return
					}
					replies <- reply
				}
			}()
		}
		return replies
	},
	"doq": func(t *testing.T, r *rig, source string, n int) <-chan []byte {
		replies := make(chan []byte, n)
		m := newTLSMaterial(t)
		c := dialDoQ(t, r.serveDoQ(m), m, source)
		for range n {
			s := c.stream()
			sendDoQ(t, s, doqQuery(t, "held.example."))
			go func() {
				if data, err := io.ReadAll(s); err == nil && len(data) > 2 {
					replies <- data[2:]
				}
			}()
		}
		return replies
	},
}

func TestOneAddressHasAtMostFourUpstreamTCPConnectionsAndEveryLargeAnswerArrives(t *testing.T) {
	const large = 3 * upstreamTCPShare
	for name, ask := range askLarge {
		t.Run(name, func(t *testing.T) {
			h := &heldTCP{tokens: make(chan struct{})}
			r := newRig(t, rigConfig{acl: aclMixed, upstream: []upstreamOption{answering(h.answer)}})
			end := sync.OnceFunc(func() { close(h.tokens) })
			t.Cleanup(end)
			r.autoForward()
			replies := ask(t, r, clientAllowed, large)
			eventually(t, "every query to be asked over UDP, and 4 of them over TCP", func() bool {
				return h.read(&h.asked) == large && h.read(&h.now) >= upstreamTCPShare
			})

			other := r.tcpClient(otherClient)
			query := buildQuery(t, 0x7777, "other.example.", true)
			tcpSend(t, other, query)
			if reply := tcpReply(t, other); !bytes.HasSuffix(reply, []byte("full-answer")) {
				t.Fatalf("another address got %x while one holds its share, want its whole answer", reply)
			}

			for i := range large {
				select {
				case h.tokens <- struct{}{}:
				case <-time.After(watchdog):
					t.Fatalf("STUCK/ENVIRONMENT, or a query over the share was dropped: Unbound is asked nothing over TCP with %d of %d large answers still owed", large-i, large)
				}
				if reply := awaitBytes(t, replies); !bytes.HasSuffix(reply, []byte("full-answer")) {
					t.Fatalf("answer %d is %x, want the whole one", i+1, reply)
				}
			}
			if peak := h.read(&h.peak); peak != upstreamTCPShare {
				t.Fatalf("one address had %d upstream TCP connections in use at once, want at most %d", peak, upstreamTCPShare)
			}
			eventually(t, "every upstream TCP connection to be closed", func() bool { return r.up.openConns() == 0 })
		})
	}
}
