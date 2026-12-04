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
	"golang.org/x/net/dns/dnsmessage"
)

// liveServer is a fake upstream that answers each query after delay and counts the connections open on its side.
type liveServer struct {
	plainServer
	delay time.Duration
	live  atomic.Int32
}

func newLiveServer(a answerer, delay time.Duration) *liveServer {
	s := &liveServer{delay: delay}
	s.answer(a)
	return s
}

func (s *liveServer) reply(q []byte) []byte {
	s.asked.Add(1)
	time.Sleep(s.delay)
	return reply(*s.a.Load(), q)
}

// serveLiveDoQ serves s over DoQ on 127.0.0.1, granting each connection maxStreams streams at a time.
func serveLiveDoQ(t *testing.T, cert tls.Certificate, s *liveServer, maxStreams int64) netip.AddrPort {
	t.Helper()
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}},
		&quic.Config{MaxIncomingStreams: maxStreams})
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

// eventually is whether cond holds within d.
func eventually(d time.Duration, cond func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

func newTestDoQ(at netip.AddrPort, conf *tls.Config, timeout time.Duration) *doqClient {
	return newClient(Server{Transport: DoQ, Addr: at, Host: "dns.test"}, at.Addr(), timeout, conf).(*doqClient)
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
	s := newLiveServer(aRecord("192.0.2.42", 60), 200*time.Millisecond)
	at := serveLiveDoT(t, cert, s)
	c := newClient(Server{Transport: DoT, Addr: at, Host: "dns.test"}, at.Addr(), 2*time.Second, &tls.Config{RootCAs: pool})
	t.Cleanup(c.close)
	var wg sync.WaitGroup
	var failed atomic.Int32
	for range 16 {
		wg.Go(func() {
			if _, err := c.exchange(context.Background(), query(t, "burst.example.", dnsmessage.TypeA, false, false)); err != nil {
				failed.Add(1)
			}
		})
	}
	wg.Wait()
	if failed.Load() != 0 || s.asked.Load() != 16 {
		t.Fatalf("%d of 16 queries failed, the server was asked %d times", failed.Load(), s.asked.Load())
	}
	if !eventually(2*time.Second, func() bool { return s.live.Load() <= 4 }) {
		t.Errorf("%d connections still open after the burst; want at most the 4 kept idle", s.live.Load())
	}
}

// Scenario (#4298): a DoQ connection replaced because its server grants no more streams still answers the query it carries, and
// is closed one timeout later.
func TestAReplacedDoQConnectionAnswersItsQueryAndClosesOneTimeoutLater(t *testing.T) {
	cert, pool := testCert(t)
	s := newLiveServer(aRecord("192.0.2.43", 60), 300*time.Millisecond)
	at := serveLiveDoQ(t, cert, s, 1)
	const timeout = time.Second
	c := newTestDoQ(at, &tls.Config{RootCAs: pool}, timeout)
	t.Cleanup(c.close)
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := c.exchange(ctx, query(t, "slow.example.", dnsmessage.TypeA, false, false))
		first <- err
	}()
	if !eventually(watchdog, func() bool { return s.asked.Load() == 1 }) {
		t.Fatal("the first query never reached the server")
	}
	if _, err := c.exchange(ctx, query(t, "next.example.", dnsmessage.TypeA, false, false)); err != nil {
		t.Fatalf("the second query, on a new connection: %v", err)
	}
	if err := <-first; err != nil {
		t.Errorf("the first query, on the replaced connection: %v; want its answer", err)
	}
	if !eventually(timeout+2*time.Second, func() bool { return s.live.Load() == 1 }) {
		t.Errorf("%d connections open %v after the replacement; want the replaced one closed", s.live.Load(), timeout+2*time.Second)
	}
}

// Scenario (#4298): a DoQ query whose own time runs out while it waits for a stream leaves the connection open for the queries
// it carries. Which query waits on which connection is up to the scheduler, so several rounds give the race its chances.
func TestADoQQueryOutOfTimeDoesNotCloseTheConnectionOthersUse(t *testing.T) {
	cert, pool := testCert(t)
	for round := range 4 {
		s := newLiveServer(aRecord("192.0.2.44", 60), 400*time.Millisecond)
		at := serveLiveDoQ(t, cert, s, 1)
		c := newTestDoQ(at, &tls.Config{RootCAs: pool}, 5*time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		held := make(chan error, 1)
		go func() {
			_, err := c.exchange(ctx, query(t, "held.example.", dnsmessage.TypeA, false, false))
			held <- err
		}()
		if !eventually(watchdog, func() bool { return s.asked.Load() == 1 }) {
			t.Fatal("the first query never reached the server")
		}
		var wg sync.WaitGroup
		var lost atomic.Int32
		for i := range 10 {
			wg.Go(func() {
				qctx := ctx
				if i%2 == 0 {
					var stop context.CancelFunc
					qctx, stop = context.WithTimeout(ctx, 150*time.Millisecond)
					defer stop()
				}
				if _, err := c.exchange(qctx, query(t, "many.example.", dnsmessage.TypeA, false, false)); err != nil && i%2 == 1 {
					t.Logf("round %d, query %d: %v", round, i, err)
					lost.Add(1)
				}
			})
		}
		wg.Wait()
		if err := <-held; err != nil {
			t.Errorf("round %d, the first query: %v", round, err)
		}
		if lost.Load() != 0 {
			t.Errorf("round %d: %d of 5 queries with time left got no answer; want none closed under them by a query out of time", round,
				lost.Load())
		}
		cancel()
		c.close()
	}
}
