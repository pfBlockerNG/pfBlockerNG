package forward

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"golang.org/x/net/dns/dnsmessage"
)

// liveServer is a fake upstream that holds every reply until the test releases them, and counts the connections open on its
// side and, over DoQ, the STREAMS_BLOCKED frames each connection received.
type liveServer struct {
	plainServer
	release chan struct{} // closed: the held replies go out, and every later one at once
	freed   sync.Once
	live    atomic.Int32

	mu      sync.Mutex
	blocked map[int]int // the connection's number, from 1 in the order they came, to its STREAMS_BLOCKED frames
}

func newLiveServer(t *testing.T, a answerer) *liveServer {
	s := &liveServer{release: make(chan struct{}), blocked: map[int]int{}}
	s.answer(a)
	t.Cleanup(s.free)
	return s
}

func (s *liveServer) free() { s.freed.Do(func() { close(s.release) }) }

func (s *liveServer) reply(q []byte) []byte {
	s.asked.Add(1)
	<-s.release
	return reply(*s.a.Load(), q)
}

func (s *liveServer) blockedOn(conn int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blocked[conn]
}

// blockedFrames is a qlog trace of server connection conn that counts the STREAMS_BLOCKED frames it receives.
type blockedFrames struct {
	s    *liveServer
	conn int
}

func (b blockedFrames) AddProducer() qlogwriter.Recorder { return b }
func (blockedFrames) SupportsSchemas(string) bool        { return true }
func (blockedFrames) Close() error                       { return nil }

func (b blockedFrames) RecordEvent(e qlogwriter.Event) {
	p, ok := e.(qlog.PacketReceived)
	if !ok {
		return
	}
	for _, f := range p.Frames {
		if _, ok := f.Frame.(*qlog.StreamsBlockedFrame); ok {
			b.s.mu.Lock()
			b.s.blocked[b.conn]++
			b.s.mu.Unlock()
		}
	}
}

// serveLiveDoQ serves s over DoQ on 127.0.0.1, granting each connection maxStreams streams at a time.
func serveLiveDoQ(t *testing.T, cert tls.Certificate, s *liveServer, maxStreams int64) netip.AddrPort {
	t.Helper()
	var conns atomic.Int32
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}},
		&quic.Config{MaxIncomingStreams: maxStreams, Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
			return blockedFrames{s, int(conns.Add(1))}
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			s.live.Add(1)
			context.AfterFunc(conn.Context(), func() { s.live.Add(-1) })
			go func() {
				for {
					st, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						q, err := readFrame(st)
						if err != nil {
							st.CancelRead(0)
							st.CancelWrite(0)
							return
						}
						out := s.reply(q)
						_, _ = st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
						_ = st.Close()
					}()
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

// serveLiveDoT serves s over DoT on 127.0.0.1.
func serveLiveDoT(t *testing.T, cert tls.Certificate, s *liveServer) netip.AddrPort {
	t.Helper()
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.live.Add(1)
			go func(c net.Conn) {
				defer s.live.Add(-1)
				defer c.Close()
				for {
					q, err := readFrame(c)
					if err != nil {
						return
					}
					out := s.reply(q)
					if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

// waitFor fails the test unless cond holds within the watchdog.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(watchdog); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("never saw %s", what)
		}
	}
}

func newTestDoQ(at netip.AddrPort, conf *tls.Config, timeout time.Duration) *doqClient {
	return newClient(Server{Transport: DoQ, Addr: at, Host: "dns.test"}, at.Addr(), timeout, conf).(*doqClient)
}

// exchangeAsync runs c.exchange of a query for name on its own goroutine; the channel gets its error.
func exchangeAsync(t *testing.T, ctx context.Context, c client, name string) <-chan error {
	done := make(chan error, 1)
	q := query(t, name, dnsmessage.TypeA, false, false)
	go func() {
		_, err := c.exchange(ctx, q)
		done <- err
	}()
	return done
}

// Scenario (#4298): a SERVFAIL or REFUSED reply fails over to the next server, and is the reply only when no server answers better.
func TestAServerFailureReplyFailsOverAndIsKeptOnlyWhenNothingAnswersBetter(t *testing.T) {
	for _, rcode := range []dnsmessage.RCode{dnsmessage.RCodeServerFailure, dnsmessage.RCodeRefused} {
		t.Run(rcode.String(), func(t *testing.T) {
			bad := newPlainServer(t, rcodeOnly(rcode, false, 0, 0))
			good := newPlainServer(t, aRecord("192.0.2.40", 60))
			r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: bad.addr}, {Transport: UDP, Addr: good.addr}}}, newClock(), Seams{})
			if m := ask(t, r, query(t, "fail.example.", dnsmessage.TypeA, false, false)); len(m.Answers) != 1 || m.RCode != dnsmessage.RCodeSuccess {
				t.Errorf("after the first server's %v: %v with %d answers; want the second server's answer", rcode, m.RCode, len(m.Answers))
			}
			only := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: bad.addr}}}, newClock(), Seams{})
			if m := ask(t, only, query(t, "fail.example.", dnsmessage.TypeA, false, false)); m.RCode != rcode {
				t.Errorf("one server answering %v: the reply is %v; want its own %v", rcode, m.RCode, rcode)
			}
		})
	}
}

// Scenario (#4298): a truncated DoT reply is the reply when no other server answers: the client gets it, not no answer at all.
func TestATruncatedReplyIsKeptWhenNoServerAnswersBetter(t *testing.T) {
	cert, pool := testCert(t)
	s := &plainServer{}
	s.answer(func(q dnsmessage.Message) dnsmessage.Message {
		m := aRecord("192.0.2.41", 60)(q)
		m.Truncated = true
		return m
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: DoT, Addr: serveDoT(t, cert, s), Host: "dns.test"}}}, newClock(),
		Seams{TLS: &tls.Config{RootCAs: pool}})
	if m, ok := answers(t, r, "tc.example."); !ok || !m.Truncated {
		t.Errorf("reply %+v (any: %v); want the one server's truncated reply", m, ok)
	}
}

// Scenario (#4298): a burst of concurrent DoT queries, each on its own connection, leaves at most the idle pool's 4 open.
func TestABurstOfDoTQueriesKeepsOnlyBoundedIdleConnections(t *testing.T) {
	cert, pool := testCert(t)
	s := newLiveServer(t, aRecord("192.0.2.42", 60))
	at := serveLiveDoT(t, cert, s)
	c := newClient(Server{Transport: DoT, Addr: at, Host: "dns.test"}, at.Addr(), watchdog, &tls.Config{RootCAs: pool})
	t.Cleanup(c.close)
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	var done []<-chan error
	for range 16 {
		done = append(done, exchangeAsync(t, ctx, c, "burst.example."))
	}
	waitFor(t, "16 queries held at once, each on its own connection", func() bool { return s.asked.Load() == 16 && s.live.Load() == 16 })
	s.free()
	for i, d := range done {
		if err := <-d; err != nil {
			t.Fatalf("query %d: %v", i+1, err)
		}
	}
	waitFor(t, "at most the 4 idle connections kept open after the burst", func() bool { return s.live.Load() <= 4 })
}

// Scenario (#4298): a DoQ connection replaced because its server grants no more streams still answers the query it carries, and
// is closed one timeout later.
func TestAReplacedDoQConnectionAnswersItsQueryAndClosesOneTimeoutLater(t *testing.T) {
	cert, pool := testCert(t)
	s := newLiveServer(t, aRecord("192.0.2.43", 60))
	at := serveLiveDoQ(t, cert, s, 1)
	const timeout = 2 * time.Second
	c := newTestDoQ(at, &tls.Config{RootCAs: pool}, timeout)
	t.Cleanup(c.close)
	first := exchangeAsync(t, context.Background(), c, "held.example.")
	waitFor(t, "the first query held on the first connection", func() bool { return s.asked.Load() == 1 })
	second := exchangeAsync(t, context.Background(), c, "next.example.")
	// the first connection's one stream is held, so the second query is held on a second connection
	waitFor(t, "the second query held on a second connection", func() bool { return s.asked.Load() == 2 })
	replaced := time.Now()
	s.free()
	if err := <-first; err != nil {
		t.Errorf("the first query, on the replaced connection: %v; want its answer", err)
	}
	if err := <-second; err != nil {
		t.Errorf("the second query, on the new connection: %v", err)
	}
	waitFor(t, "the replaced connection closed", func() bool { return s.live.Load() == 1 })
	if took := time.Since(replaced); took < timeout/2 {
		t.Errorf("the replaced connection closed %v after the replacement; want about the %v timeout", took, timeout)
	}
}

// pausedCtx is a context whose first Deadline call waits for resume, after telling at: an exchange asks it once it holds its
// connection and before it opens a stream.
type pausedCtx struct {
	context.Context
	at, resume chan struct{}
	once       sync.Once
}

func (c *pausedCtx) Deadline() (time.Time, bool) {
	c.once.Do(func() {
		close(c.at)
		<-c.resume
	})
	return c.Context.Deadline()
}

// Scenario (#4298): a DoQ query whose own context ends while it waits for a stream on the connection that replaced its own
// leaves that connection open for the query it carries.
func TestADoQQueryOutOfTimeDoesNotCloseTheConnectionOthersUse(t *testing.T) {
	cert, pool := testCert(t)
	s := newLiveServer(t, aRecord("192.0.2.44", 60))
	at := serveLiveDoQ(t, cert, s, 1)
	c := newTestDoQ(at, &tls.Config{RootCAs: pool}, watchdog)
	t.Cleanup(c.close)

	first := exchangeAsync(t, context.Background(), c, "held.example.")
	waitFor(t, "the first query held on C0", func() bool { return s.asked.Load() == 1 })

	sctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	paused := &pausedCtx{Context: sctx, at: make(chan struct{}), resume: make(chan struct{})}
	short := exchangeAsync(t, paused, c, "short.example.")
	<-paused.at // the short query holds C0, which has no stream left

	long := exchangeAsync(t, context.Background(), c, "long.example.")
	waitFor(t, "the long query held on C1, which replaced C0", func() bool { return s.asked.Load() == 2 && s.live.Load() == 2 })

	close(paused.resume) // the short query finds C0 full, moves to C1 and waits there for a stream
	waitFor(t, "the short query waiting for a stream on C1", func() bool { return s.blockedOn(2) > 0 })
	cancel()
	if err := <-short; err == nil {
		t.Fatal("the short query was answered; want its context's end")
	}

	s.free()
	if err := <-long; err != nil {
		t.Errorf("the long query, on C1: %v; want its answer, not C1 closed by the short query's end", err)
	}
	if err := <-first; err != nil {
		t.Errorf("the first query, on C0: %v", err)
	}
}
