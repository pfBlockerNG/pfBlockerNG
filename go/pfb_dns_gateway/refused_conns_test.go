package main

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// A client the ACL refuses gets its REFUSED answer from a few connection slots of its own, 8 for TCP and DoT, 8 for DoH
// and 8 for DoQ, and its connection ends once it is answered. It never holds one of the 128 slots of the clients the
// gateway answers, and they never hold one of its 8.

const (
	refusedSlots   = 8
	clientRefused2 = "127.0.0.20"
	aclOwnSlots    = "access-control: 127.0.0.0/8 refuse\naccess-control: 127.0.0.5/32 allow\n"
)

// slotRig is one connection-holding transport of a gateway. hold opens a connection that sends no query and reports
// whether the gateway kept it; ask is one query on a connection of its own, nil when the gateway closed it unanswered.
type slotRig struct {
	r    *rig
	hold func(t *testing.T, source string) (kept func() bool)
	ask  func(t *testing.T, source string) []byte
}

func refusedQuery(t *testing.T) []byte { return buildQuery(t, 0, "example.", true) }

// askOn sends one query on c and returns the reply, nil when the gateway closed c instead. It closes c.
func askOn(t *testing.T, c net.Conn) []byte {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(watchdog))
	_, werr := c.Write(framed(refusedQuery(t)))
	var size [2]byte
	_, rerr := io.ReadFull(c, size[:])
	if errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatal("STUCK/ENVIRONMENT: a connection was neither answered nor closed")
	}
	if werr != nil || rerr != nil {
		return nil
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("the reply ended early: %v", err)
	}
	return reply
}

// startTLS runs a TLS handshake on c and returns the TLS connection, nil when the gateway closed c instead.
func startTLS(t *testing.T, c net.Conn, m tlsMaterial) *tls.Conn {
	t.Helper()
	tc := tls.Client(c, m.clientConfig())
	_ = tc.SetDeadline(time.Now().Add(watchdog))
	err := tc.Handshake()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("STUCK/ENVIRONMENT: a TLS handshake was neither answered nor refused")
	}
	if err != nil {
		return nil
	}
	return tc
}

var slotRigs = map[string]func(t *testing.T) slotRig{
	"tcp": func(t *testing.T) slotRig {
		r := newRig(t, rigConfig{acl: aclOwnSlots, perAddr: noAddrCap})
		return slotRig{r: r,
			hold: func(t *testing.T, source string) func() bool {
				c := r.tcpClient(source)
				return func() bool { return askOn(t, c) != nil }
			},
			ask: func(t *testing.T, source string) []byte { return askOn(t, r.tcpClient(source)) }}
	},
	"dot": func(t *testing.T) slotRig {
		r := newRig(t, rigConfig{acl: aclOwnSlots, perAddr: noAddrCap})
		m := newTLSMaterial(t)
		addr := r.serveDoT(m)
		return slotRig{r: r,
			hold: func(t *testing.T, source string) func() bool {
				c := dialRawFrom(t, addr.String(), source)
				return func() bool { return startTLS(t, c, m) != nil }
			},
			ask: func(t *testing.T, source string) []byte {
				c := startTLS(t, dialRawFrom(t, addr.String(), source), m)
				if c == nil {
					return nil
				}
				return askOn(t, c)
			}}
	},
	"doh": func(t *testing.T) slotRig {
		r := newRig(t, rigConfig{acl: aclOwnSlots, perAddr: noAddrCap})
		m := newTLSMaterial(t)
		addr := r.serveDoH(m)
		return slotRig{r: r,
			hold: func(t *testing.T, source string) func() bool {
				c := dialRawFrom(t, addr.String(), source)
				return func() bool { return startTLS(t, c, m) != nil }
			},
			ask: func(t *testing.T, source string) []byte {
				c := newDoHClient(t, addr, m, dohOptions{source: source})
				defer c.http.CloseIdleConnections()
				resp, err := c.http.Do(c.get(dnsParam(refusedQuery(t))))
				if err != nil {
					return nil
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				return body
			}}
	},
	"doq": func(t *testing.T) slotRig {
		r := newRig(t, rigConfig{acl: aclOwnSlots, perAddr: noAddrCap})
		m := newTLSMaterial(t)
		addr := r.serveDoQ(m)
		return slotRig{r: r,
			hold: func(t *testing.T, source string) func() bool {
				_, err := tryDialDoQ(t, addr, doqConfig(m), source)
				return func() bool { return err == nil }
			},
			ask: func(t *testing.T, source string) []byte {
				conn, err := tryDialDoQ(t, addr, doqConfig(m), source)
				if err != nil {
					return nil
				}
				defer func() { _ = conn.CloseWithError(0, "") }()
				return (&doqClient{t: t, conn: conn}).query(refusedQuery(t))
			}}
	},
}

func isRefusedReply(reply []byte) bool { return len(reply) >= 12 && reply[3]&0x0f == 5 }

func isAnswer(reply []byte) bool {
	return len(reply) >= 12 && reply[2]&0x80 != 0 && reply[3]&0x0f == 0
}

// As many refused connections as there are slots for answered clients: 8 are kept, the rest are closed, and an allowed
// client connects and is answered.
func TestRefusedClientsHoldNoSlotOfTheClientsTheGatewayAnswers(t *testing.T) {
	for name, start := range slotRigs {
		t.Run(name, func(t *testing.T) {
			s := start(t)
			s.r.autoAnswer(echoAnswer)
			kept := make([]func() bool, maxTCPConns)
			for i := range kept {
				kept[i] = s.hold(t, []string{clientRefused, clientRefused2}[i%2])
			}
			if reply := s.ask(t, clientAllowed); !isAnswer(reply) {
				t.Fatalf("with %d connections of refused clients opened, an allowed client's query got %x, want an answer", len(kept), reply)
			}
			// Connections are admitted in the order they were opened. The last are looked at first: looking at a kept one ends it.
			for _, i := range []int{len(kept) - 1, refusedSlots, refusedSlots - 1, 0} {
				if got, want := kept[i](), i < refusedSlots; got != want {
					t.Errorf("connection %d of refused clients: kept = %v, want %v: they have %d slots", i+1, got, want, refusedSlots)
				}
			}
			if n := strings.Count(s.r.logs.joined(), "client limit of"); n != 1 {
				t.Errorf("the connections closed in one burst must log once, got %d lines: %s", n, s.r.logs.joined())
			}
		})
	}
}

// TCP and DoT share the 8, as they share the 128.
func TestRefusedTCPAndDoTClientsShareTheirSlots(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclOwnSlots})
	m := newTLSMaterial(t)
	addr := r.serveDoT(m)
	for range refusedSlots {
		r.tcpClient(clientRefused)
	}
	requireTCPClosed(t, r.tcpClient(clientRefused)) // accepted in order: once this one is shut, the first 8 hold their slots
	requireTCPClosed(t, dialRawFrom(t, addr.String(), clientRefused2))
}

// All 128 slots held by allowed clients: a refused client is still told REFUSED, more than 8 times in a row, because
// each connection gives its slot back.
func TestRefusedClientIsAnsweredWhileAllowedClientsHoldEverySlot(t *testing.T) {
	for name, start := range slotRigs {
		t.Run(name, func(t *testing.T) {
			s := start(t)
			s.r.autoAnswer(echoAnswer)
			for range maxTCPConns {
				s.hold(t, clientAllowed)
			}
			if reply := s.ask(t, clientAllowed); reply != nil {
				t.Fatalf("an allowed client over the cap got %x, want a closed connection", reply)
			}
			if reply := s.ask(t, clientRefused); !isRefusedReply(reply) {
				t.Fatalf("a refused client got %x, want REFUSED", reply)
			}
			for i := range refusedSlots + 1 {
				eventually(t, "a slot of the refused clients to be given back", func() bool {
					reply := s.ask(t, clientRefused)
					if reply != nil && !isRefusedReply(reply) {
						t.Fatalf("query %d of a refused client got %x, want REFUSED", i+2, reply)
					}
					return reply != nil
				})
			}
			s.r.requireNoOtherQuery()
		})
	}
}

// requireEnd asserts that the gateway ends c with an orderly close: end of stream, nothing before it and no reset. A
// reset could throw away the answer before the client reads it.
func requireEnd(t *testing.T, c net.Conn, after string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(watchdog))
	n, err := c.Read(make([]byte, 1))
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("STUCK/ENVIRONMENT: after %s the gateway left the connection open for the whole watchdog", after)
	}
	if n != 0 || err != io.EOF {
		t.Fatalf("after %s: read %d bytes, err=%v; want the end of the stream", after, n, err)
	}
}

// A refused client's TCP or DoT connection ends once it is told REFUSED, also when it sent another query behind the
// first, and once it sends anything that is not a query.
func TestRefusedTCPAndDoTConnectionEndsWithItsFirstMessage(t *testing.T) {
	for _, dot := range []bool{false, true} {
		t.Run(streamName(dot), func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed})
			r.autoAnswer(echoAnswer)
			dial := streamDialer(t, r, dot)

			query := buildQuery(t, 0x6666, "example.", true)
			c := dial(clientRefused)
			second := framed(buildQuery(t, 0x6667, "example.", true))
			if _, err := c.Write(append(framed(query), second...)); err != nil {
				t.Fatal(err)
			}
			requireRefused(t, query, tcpReply(t, c))
			requireEnd(t, c, "REFUSED")

			for name, frame := range nonQueryFrames(t) {
				c := dial(clientRefused)
				if _, err := c.Write(framed(frame)); err != nil {
					t.Fatal(err)
				}
				requireEnd(t, c, "a frame that is not a query: "+name)
			}
			r.requireNoOtherQuery()
		})
	}
}

// A client that is refused only after it connected is owed the answers to what it asked before: they are sent, then its
// connection ends and its slot is free for a client the gateway answers.
func TestClientRefusedWhileConnectedGetsItsEarlierAnswersBeforeTheConnectionEnds(t *testing.T) {
	for _, dot := range []bool{false, true} {
		t.Run(streamName(dot), func(t *testing.T) {
			r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
			release := make(chan struct{})
			r.autoAnswer(func(q decidedQuery) []byte { <-release; return echoAnswer(q) })
			c := streamDialer(t, r, dot)(clientAllowed)
			tcpSend(t, c, buildQuery(t, 1, "early.example.", true))
			r.nextQuery()

			serveRowsUnannounced(t, r.g.acl, "access-control: "+clientAllowed+"/32 refuse\n")
			query := buildQuery(t, 2, "late.example.", true)
			tcpSend(t, c, query)
			requireRefused(t, query, tcpReply(t, c))
			close(release)
			if reply := tcpReply(t, c); binary.BigEndian.Uint16(reply) != 1 || !isAnswer(reply) {
				t.Fatalf("the query accepted before the change got %x, want its answer", reply)
			}
			requireEnd(t, c, "its last answer")
			eventually(t, "the connection's slot to be freed", func() bool { return r.g.tcpConns.Load() == 0 })
		})
	}
}

// openClients is how many TCP-based client connections the gateway has open.
func openClients(g *gateway) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.clients)
}

// A refused DoH peer's connection ends after its answer, over HTTP/1.1 and HTTP/2. A trusted front end's does not: it
// carries other clients, whichever of them is refused.
func TestRefusedDoHConnectionEndsAfterItsAnswerButNotATrustedFrontEnds(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			const frontEnd = "127.0.0.6"
			r, m, addr := newDoHRig(t, frontEnd)
			r.autoAnswer(echoAnswer)
			query := refusedQuery(t)

			front := newDoHClient(t, addr, m, dohOptions{source: frontEnd, h2: h2})
			for i := range 3 {
				reused := false
				req := front.get(dnsParam(query), "X-Forwarded-For", clientRefused)
				req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
					GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}))
				resp, body := front.do(req)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("the front end's request %d got status %d, want 200", i+1, resp.StatusCode)
				}
				requireRefused(t, query, body)
				if i > 0 && !reused {
					t.Fatalf("the front end's request %d needed a new connection: a refused client ended the one it shares", i+1)
				}
			}
			front.http.CloseIdleConnections()
			eventually(t, "the front end's connection to be closed", func() bool { return openClients(r.g) == 0 })

			direct := newDoHClient(t, addr, m, dohOptions{source: clientRefused, h2: h2})
			resp, body := direct.do(direct.get(dnsParam(query)))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("the refused client got status %d, want 200 carrying REFUSED", resp.StatusCode)
			}
			requireRefused(t, query, body)
			eventually(t, "the refused client's connection to end", func() bool { return openClients(r.g) == 0 })
			r.requireNoOtherQuery()
		})
	}
}

// A trusted front end that names the client in a PROXY header opens one connection per client, so the connection ends
// after that client is told REFUSED, over HTTP/1.1 and HTTP/2, as a direct client's does.
func TestRefusedDoHConnectionEndsAfterItsAnswerWhenAPROXYHeaderNamesTheClient(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			const frontEnd = "127.0.0.6"
			r, m, addr := newDoHRig(t, frontEnd)
			if r.g.tcpIdle <= watchdog {
				t.Fatalf("the gateway's idle limit %v must outlast the wait for the end %v", r.g.tcpIdle, watchdog)
			}
			r.autoAnswer(echoAnswer)
			query := refusedQuery(t)

			named := newDoHClient(t, addr, m, dohOptions{source: frontEnd, h2: h2, prefix: pp2TCP(clientRefused+":51000", "192.0.2.1:443")})
			resp, body := named.do(named.get(dnsParam(query)))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("the client the PROXY header names got status %d, want 200 carrying REFUSED", resp.StatusCode)
			}
			requireRefused(t, query, body)
			eventually(t, "the connection whose PROXY header names the refused client to end", func() bool { return openClients(r.g) == 0 })
			r.requireNoOtherQuery()
		})
	}
}

// A refused DoQ client's connection ends once it is told REFUSED, with DOQ_NO_ERROR; a second query it sent at once is
// told REFUSED too.
func TestRefusedDoQConnectionEndsAfterItsAnswer(t *testing.T) {
	r, m, addr := newDoQRig(t, rigConfig{})
	r.autoAnswer(echoAnswer)
	c := dialDoQ(t, addr, m, clientRefused)
	query := refusedQuery(t)
	first, second := c.stream(), c.stream()
	sendDoQ(t, first, query)
	sendDoQ(t, second, query)
	for i, s := range []*quic.Stream{first, second} {
		data, err := readDoQ(t, s)
		if err != io.EOF {
			t.Fatalf("query %d: the stream ended with %v, want REFUSED and a FIN", i+1, err)
		}
		requireRefused(t, query, unframe(t, data))
	}
	requireConnClosed(t, c.conn, rfcDoQNoError)
	r.requireNoOtherQuery()
}

// The same on DoQ as on TCP and DoT: a client refused only after it connected gets the answer to what it asked before,
// however long that takes, and then its connection ends.
func TestClientRefusedWhileConnectedOverDoQGetsItsEarlierAnswerBeforeTheConnectionEnds(t *testing.T) {
	r, m, addr := newDoQRig(t, rigConfig{})
	release := make(chan struct{})
	r.autoAnswer(func(q decidedQuery) []byte { <-release; return echoAnswer(q) })
	c := dialDoQ(t, addr, m, clientAllowed)
	early := c.stream()
	sendDoQ(t, early, doqQuery(t, "early.example."))
	r.nextQuery()

	serveRowsUnannounced(t, r.g.acl, "access-control: "+clientAllowed+"/32 refuse\n")
	query := doqQuery(t, "late.example.")
	requireRefused(t, query, c.query(query))
	// The wait changes nothing a client can see, so the test looks for the wait itself.
	eventually(t, "the refused connection's wait for the query accepted before the change", func() bool {
		return waitingIn("(*idleGroup).Wait(", "(*gateway).serveQUICConn.")
	})
	close(release)
	data, err := readDoQ(t, early)
	if err != io.EOF {
		t.Fatalf("the query accepted before the change ended with %v, want its answer", err)
	}
	if reply := unframe(t, data); !isAnswer(reply) {
		t.Fatalf("the query accepted before the change got %x, want its answer", reply)
	}
	requireConnClosed(t, c.conn, rfcDoQNoError)
}

// slowLinger leaves a slow host the time to change the rows before a refused client's DoQ connection ends.
var slowLinger = rigConfig{beforeServe: func(g *gateway) { g.doqLinger = 3 * time.Second }}

// A client that is allowed again after it was told REFUSED keeps its connection: a query it then asks is answered, also
// when that takes longer than the wait before a refused client's connection ends. Refused once more, its connection ends.
func TestDoQClientAllowedAgainAfterARefusalKeepsItsConnectionUntilItIsRefusedAgain(t *testing.T) {
	r, m, addr := newDoQRig(t, slowLinger)
	r.autoAnswer(func(q decidedQuery) []byte {
		time.Sleep(2 * r.g.doqLinger) // a slow name: the answer comes after the wait, which began at the REFUSED, is over
		return echoAnswer(q)
	})
	c := dialDoQ(t, addr, m, clientRefused)
	query := refusedQuery(t)
	requireRefused(t, query, c.query(query))

	serveRowsUnannounced(t, r.g.acl, "access-control: "+clientRefused+"/32 allow\n")
	reply, err := doqRound(t, c, doqQuery(t, "slow.example."))
	if err != nil {
		t.Fatalf("the query of a client allowed again ended with %v, want its answer", err)
	}
	if !isAnswer(reply) {
		t.Fatalf("the query of a client allowed again got %x, want its answer", reply)
	}

	serveRowsUnannounced(t, r.g.acl, "access-control: "+clientRefused+"/32 refuse\n")
	requireRefused(t, query, c.query(query))
	requireConnClosed(t, c.conn, rfcDoQNoError)
}

// The same with nothing asked before the wait is over: the connection is still there for the next query.
func TestDoQClientAllowedAgainKeepsAnIdleConnectionPastTheWait(t *testing.T) {
	r, m, addr := newDoQRig(t, slowLinger)
	r.autoAnswer(echoAnswer)
	c := dialDoQ(t, addr, m, clientRefused)
	query := refusedQuery(t)
	requireRefused(t, query, c.query(query))
	waits := func() bool { return waitingIn("(*gateway).serveQUICConn.func", "created by") } // the wait's own goroutine
	eventually(t, "the wait before the refused connection's end to start", waits)
	serveRowsUnannounced(t, r.g.acl, "access-control: "+clientRefused+"/32 allow\n")
	eventually(t, "the wait to be over", func() bool { return !waits() })

	reply, err := doqRound(t, c, doqQuery(t, "after.example."))
	if err != nil {
		t.Fatalf("the query of a client allowed again ended with %v, want its answer", err)
	}
	if !isAnswer(reply) {
		t.Fatalf("the query of a client allowed again got %x, want its answer", reply)
	}
}

// The same with the second refusal while the client's query is still being resolved: that query is answered first, also
// when the wait of the first refusal is still running.
func TestDoQClientRefusedAgainGetsTheAnswerToWhatItAskedWhileAllowed(t *testing.T) {
	r, m, addr := newDoQRig(t, slowLinger)
	release := make(chan struct{})
	r.autoAnswer(func(q decidedQuery) []byte { <-release; return echoAnswer(q) })
	c := dialDoQ(t, addr, m, clientRefused)
	query := refusedQuery(t)
	requireRefused(t, query, c.query(query))

	serveRowsUnannounced(t, r.g.acl, "access-control: "+clientRefused+"/32 allow\n")
	allowed := c.stream()
	sendDoQ(t, allowed, doqQuery(t, "allowed.example."))
	r.nextQuery()
	serveRowsUnannounced(t, r.g.acl, "access-control: "+clientRefused+"/32 refuse\n")
	requireRefused(t, query, c.query(query))
	eventually(t, "the refused connection's wait for the query accepted while its client was allowed", func() bool {
		return waitingIn("(*idleGroup).Wait(", "(*gateway).serveQUICConn.")
	})
	close(release)
	data, err := readDoQ(t, allowed)
	if err != io.EOF {
		t.Fatalf("the query accepted while the client was allowed ended with %v, want its answer", err)
	}
	if reply := unframe(t, data); !isAnswer(reply) {
		t.Fatalf("the query accepted while the client was allowed got %x, want its answer", reply)
	}
	requireConnClosed(t, c.conn, rfcDoQNoError)
}

// The same for a query the ACL has let through and the gateway has only just taken: it is one of those the connection's
// end waits for.
func TestDoQClientRefusedAgainGetsTheAnswerToAQueryOnlyJustLetThrough(t *testing.T) {
	entered, resume := make(chan struct{}, 1), make(chan struct{})
	r, m, addr := newDoQRig(t, rigConfig{beforeServe: func(g *gateway) {
		g.doqLinger = 3 * time.Second
		g.doqLetThrough = func() { entered <- struct{}{}; <-resume }
	}})
	r.autoAnswer(echoAnswer)
	letGo := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(letGo)
	c := dialDoQ(t, addr, m, clientRefused)
	query := refusedQuery(t)
	requireRefused(t, query, c.query(query))

	serveRowsUnannounced(t, r.g.acl, "access-control: "+clientRefused+"/32 allow\n")
	allowed := c.stream()
	sendDoQ(t, allowed, doqQuery(t, "allowed.example."))
	select {
	case <-entered:
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: the query of the client allowed again was not let through")
	}
	serveRowsUnannounced(t, r.g.acl, "access-control: "+clientRefused+"/32 refuse\n")
	requireRefused(t, query, c.query(query))
	eventually(t, "the refused connection's wait for the query just let through", func() bool {
		return waitingIn("(*idleGroup).Wait(", "(*gateway).serveQUICConn.")
	})
	letGo()
	if data, err := readDoQ(t, allowed); err != io.EOF || !isAnswer(unframe(t, data)) {
		t.Fatalf("the query let through before the refusal got %x (%v), want its answer", data, err)
	}
	requireConnClosed(t, c.conn, rfcDoQNoError)
}

// A deny ends the open connection of a refused DoH client too, though it holds no share of an address.
func TestDenyEndsTheOpenDoHConnectionOfARefusedClient(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed, beforeServe: func(g *gateway) { g.handshake = time.Minute }}) // nothing else ends it within the watchdog
	addr := r.serveDoH(newTLSMaterial(t))
	c := dialRawFrom(t, addr.String(), clientRefused)
	eventually(t, "the connection to be accepted", func() bool { return openClients(r.g) == 1 })

	rewriteACL(t, r, "access-control: "+clientRefused+"/32 deny\n")
	requireHungUp(t, c, "the deny, with nothing sent")
	eventually(t, "the connection to be released", func() bool { return openClients(r.g) == 0 })
}
