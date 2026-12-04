package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Conformance and hostile-reply tests of the forwarder's upstream transports (#4298), each against an in-process upstream.

// Every transport carries the query to its upstream and hands back the upstream's answer under the client's own ID.
// DoQ (RFC 9250 4.2.1) and DoH (RFC 8484 4.1) send ID 0; DoH is an HTTP/2 or HTTP/3 POST of application/dns-message to
// /dns-query.
func TestFwdEveryTransportReturnsTheUpstreamsAnswerUnderTheClientsID(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	for _, rig := range fwdAllRigs() {
		t.Run(rig.name, func(t *testing.T) {
			server, hits := rig.serve(t, serverTLS, fwdAnswer("192.0.2.1"))
			r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server)
			q := buildQuery(t, 0xbeef, "www.example.", true)

			reply := mustAnswer(t, fwdCtx(t), r, q)

			if got := answerIP(t, q, reply); got != "192.0.2.1" {
				t.Fatalf("answer = %s, want the upstream's 192.0.2.1", got)
			}
			hit := recvHit(t, hits)
			if !bytes.Equal(hit.wire[2:], q[2:]) {
				t.Fatalf("upstream got %x, want the query %x past its ID", hit.wire, q)
			}
			switch rig.transport {
			case fwdDoQ, fwdDoH2, fwdDoH3:
				if id := binary.BigEndian.Uint16(hit.wire); id != 0 {
					t.Fatalf("upstream got ID %#x, want 0", id)
				}
			}
			switch rig.transport {
			case fwdDoH2, fwdDoH3:
				type request struct {
					proto              int
					method, ctype, uri string
				}
				want := request{2, http.MethodPost, "application/dns-message", "/dns-query"}
				if rig.transport == fwdDoH3 {
					want.proto = 3
				}
				if got := (request{hit.proto, hit.method, hit.ctype, hit.uri}); got != want {
					t.Fatalf("DoH request = %+v, want %+v", got, want)
				}
			}
		})
	}
}

// fwdHostileReplies are answers that do not answer the query: each must be refused, never handed to the client.
var fwdHostileReplies = []struct {
	name  string
	reply func(t *testing.T) func(q []byte) []byte
}{
	{"another ID", func(t *testing.T) func([]byte) []byte {
		return func(q []byte) []byte {
			a := fwdAnswer("192.0.2.66")(q)
			a[0] ^= 0xff
			return a
		}
	}},
	{"another question", func(t *testing.T) func([]byte) []byte {
		return func(q []byte) []byte {
			other := buildQuery(t, binary.BigEndian.Uint16(q), "other.example.", true)
			return fwdAnswer("192.0.2.66")(other)
		}
	}},
	{"no header", func(*testing.T) func([]byte) []byte { return func([]byte) []byte { return []byte{1, 2, 3, 4, 5} } }},
	{"the query echoed, QR clear", func(*testing.T) func([]byte) []byte { return slices.Clone[[]byte] }},
}

// An encrypted transport refuses a reply that does not answer the query: the exchange fails and nothing reaches the client.
func TestFwdEncryptedTransportsRefuseRepliesThatDoNotAnswerTheQuery(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	for _, rig := range fwdEncryptedRigs {
		for _, hostile := range fwdHostileReplies {
			t.Run(rig.name+"/"+hostile.name, func(t *testing.T) {
				server, hits := rig.serve(t, serverTLS, hostile.reply(t))
				r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server)
				ctx := fwdCtx(t)

				reply, err := r.exchange(ctx, buildQuery(t, 0x1234, "www.example.", true))

				if ctx.Err() != nil {
					t.Fatal("STUCK/ENVIRONMENT: the exchange outlived the watchdog")
				}
				if err == nil {
					t.Fatalf("exchange = %x, want an error for a reply with %s", reply, hostile.name)
				}
				recvHit(t, hits)
			})
		}
	}
}

// Plain UDP ignores datagrams that do not answer the query (spoofed or stale) and takes the one that does.
func TestFwdPlainSkipsDatagramsThatDoNotAnswerTheQuery(t *testing.T) {
	pc := fwdListenUDP(t)
	fwdServeUDP(t, pc, func(q []byte) [][]byte {
		var out [][]byte
		for _, hostile := range fwdHostileReplies {
			out = append(out, hostile.reply(t)(q))
		}
		return append(out, fwdAnswer("192.0.2.1")(q))
	})
	r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), nil, nil), fwdLoopbackServer(t, pc.LocalAddr(), fwdPlain))
	q := buildQuery(t, 0x4321, "www.example.", true)

	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.1" {
		t.Fatalf("answer = %s, want the one datagram that answers the query (192.0.2.1)", got)
	}
}

// Plain asks again over TCP, on the same address, when the UDP answer is truncated.
func TestFwdPlainAsksAgainOverTCPWhenTheAnswerIsTruncated(t *testing.T) {
	pc, ln := fwdUDPAndTCP(t)
	fwdServeUDP(t, pc, func(q []byte) [][]byte {
		a := fwdAnswer("192.0.2.1")(q)
		a[2] |= 0x02 // TC
		return [][]byte{a}
	})
	tcpHits := fwdServeStream(t, ln, fwdFramed(fwdAnswer("192.0.2.2")))
	r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), nil, nil), fwdLoopbackServer(t, pc.LocalAddr(), fwdPlain))
	q := buildQuery(t, 0x4321, "big.example.", true)

	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.2" {
		t.Fatalf("answer = %s, want the TCP answer 192.0.2.2", got)
	}
	recvHit(t, tcpHits)
}

// A stream transport refuses a frame that ends before the length it announced.
func TestFwdStreamTransportsRefuseAFrameCutShort(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	cut := func(q []byte) []byte {
		a := fwdAnswer("192.0.2.1")(q)
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(a)+40)), a...)
	}
	serve := map[string]func(t *testing.T) (fwdServer, chan fwdHit){
		"DoT": func(t *testing.T) (fwdServer, chan fwdHit) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
			if err != nil {
				t.Fatal(err)
			}
			return fwdLoopbackServer(t, ln.Addr(), fwdDoT), fwdServeStream(t, ln, cut)
		},
		"DoQ": func(t *testing.T) (fwdServer, chan fwdHit) {
			pc := fwdListenUDP(t)
			return fwdLoopbackServer(t, pc.LocalAddr(), fwdDoQ), fwdServeDoQ(t, pc, serverTLS, cut)
		},
	}
	for name, start := range serve {
		t.Run(name, func(t *testing.T) {
			server, hits := start(t)
			r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server)
			ctx := fwdCtx(t)

			reply, err := r.exchange(ctx, buildQuery(t, 0x1234, "www.example.", true))

			if ctx.Err() != nil {
				t.Fatal("STUCK/ENVIRONMENT: the exchange outlived the watchdog")
			}
			if err == nil {
				t.Fatalf("exchange = %x, want an error for a frame cut short", reply)
			}
			recvHit(t, hits)
		})
	}
}

// DoH takes only a 200 response of type application/dns-message no longer than a DNS message.
func TestFwdDoHRefusesResponsesThatAreNotADNSMessage(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	rows := []struct {
		name string
		h    func(w http.ResponseWriter, q []byte)
	}{
		{"status 500", func(w http.ResponseWriter, q []byte) {
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write(fwdAnswer("192.0.2.1")(q))
		}},
		{"text/html", func(w http.ResponseWriter, q []byte) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(fwdAnswer("192.0.2.1")(q))
		}},
		{"longer than a DNS message", func(w http.ResponseWriter, q []byte) {
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(append(fwdAnswer("192.0.2.1")(q), make([]byte, maxWire)...))
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			hits := fwdHits()
			fwdServeDoH2(t, ln, serverTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var q bytes.Buffer
				_, _ = q.ReadFrom(r.Body)
				hits <- fwdHit{wire: q.Bytes()}
				row.h(w, q.Bytes())
			}))
			r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), fwdLoopbackServer(t, ln.Addr(), fwdDoH2))
			ctx := fwdCtx(t)

			reply, err := r.exchange(ctx, buildQuery(t, 0x1234, "www.example.", true))

			if ctx.Err() != nil {
				t.Fatal("STUCK/ENVIRONMENT: the exchange outlived the watchdog")
			}
			if err == nil {
				t.Fatalf("exchange = %x, want an error for a response with %s", reply, row.name)
			}
			recvHit(t, hits)
		})
	}
}

// An exchange whose query is abandoned (the client's context ends) returns at once on every transport, even while the
// upstream is still silent.
func TestFwdAnExchangeEndsWhenItsQueryIsAbandoned(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	for _, rig := range fwdAllRigs() {
		t.Run(rig.name, func(t *testing.T) {
			server, hits := rig.serve(t, serverTLS, func([]byte) []byte { return nil })
			r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server)
			ctx, cancel := context.WithCancel(t.Context())
			done := fwdAsync(ctx, r, buildQuery(t, 0x1234, "www.example.", true))
			recvHit(t, hits)

			cancel()

			if res := fwdWait(t, done); res.err == nil {
				t.Fatalf("exchange = %x after its query was abandoned, want an error", res.reply)
			}
		})
	}
}

// Queries sharing one upstream connection at the same time each get their own answer.
func TestFwdConcurrentQueriesEachGetTheirOwnAnswer(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	for _, rig := range fwdAllRigs() {
		t.Run(rig.name, func(t *testing.T) {
			server, _ := rig.serve(t, serverTLS, fwdAnswer("192.0.2.1"))
			r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server)
			ctx := fwdCtx(t)
			var wg sync.WaitGroup
			errs := make(chan error, 32)
			for i := range 32 {
				wg.Go(func() {
					q := buildQuery(t, uint16(i), fmt.Sprintf("q%d.example.", i), true)
					reply, err := r.exchange(ctx, q)
					if err != nil {
						errs <- fmt.Errorf("query %d: %w", i, err)
						return
					}
					var m dnsmessage.Message
					if err := m.Unpack(reply); err != nil || m.ID != uint16(i) || len(m.Questions) != 1 ||
						m.Questions[0].Name.String() != fmt.Sprintf("q%d.example.", i) {
						errs <- fmt.Errorf("query %d got reply %x, want its own answer", i, reply)
					}
				})
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(err)
			}
		})
	}
}
