package dns

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// heldQueries is a decider that answers a query for held.example. once release has run, one for slow.example. late enough that
// queries sent together overlap, and any other at once.
type heldQueries struct {
	seen           chan []byte // every query it got
	hold           chan struct{}
	release        func()
	inFlight, peak atomic.Int64
}

func (d *heldQueries) Resolve(wire []byte, _ string, _ func([]byte) []byte, _, _, _ string) []byte {
	n := d.inFlight.Add(1)
	defer d.inFlight.Add(-1)
	for p := d.peak.Load(); n > p && !d.peak.CompareAndSwap(p, n); p = d.peak.Load() {
	}
	d.seen <- wire
	if bytes.Contains(wire, []byte("held")) {
		<-d.hold
	}
	if bytes.Contains(wire, []byte("slow")) {
		time.Sleep(5 * time.Millisecond)
	}
	return echoAnswer(decidedQuery{wire: wire})
}

func (d *heldQueries) Degraded() []decider.DegradedPart { return nil }
func (d *heldQueries) Close()                           {}

func (d *heldQueries) await(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		select {
		case <-d.seen:
		case <-time.After(watchdog):
			t.Fatalf("STUCK/ENVIRONMENT: the decider got %d queries, want %d", i, n)
		}
	}
}

// newLimitsRig is a gateway that served every transport with the default limits and was then handed limits (#5728).
func newLimitsRig(t *testing.T, limits Limits) (*reloadRig, *heldQueries) {
	t.Helper()
	r, _ := newReloadRig(t)
	d := &heldQueries{seen: make(chan []byte, 1024), hold: make(chan struct{})}
	d.release = sync.OnceFunc(func() { close(d.hold) })
	t.Cleanup(d.release)
	r.g.seams.open = func(decider.Options) (frontend, error) { return d, nil }
	changed := *r.cfg
	changed.Limits = limits
	r.cfg = &changed
	r.apply()
	r.readAddresses()
	return r, d
}

func dialPlainTCP(t *testing.T, addr netip.AddrPort) net.Conn {
	t.Helper()
	return dialRawFrom(t, addr.String(), "127.0.0.1")
}

// requireReached waits for the log line of a limit reached. While it waits, a query the decider gets is one the limit let through.
func requireReached(t *testing.T, r *reloadRig, d *heldQueries, line string) {
	t.Helper()
	for deadline := time.Now().Add(watchdog); r.logCount(line) == 0; time.Sleep(time.Millisecond) {
		select {
		case q := <-d.seen:
			t.Fatalf("the decider got query %x over the limit; want it held back and %q logged", q, line)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("STUCK/ENVIRONMENT: %q was never logged:\n%s", line, r.logs.text())
		}
	}
}

func TestTheConfiguredUDPQueryLimitDropsTheQueryOverIt(t *testing.T) {
	r, d := newLimitsRig(t, Limits{UDPQueries: 2})
	c, err := net.Dial("udp4", r.plain.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	for id := range uint16(3) {
		if _, err := c.Write(buildQuery(t, id+1, "held.example.", true)); err != nil {
			t.Fatal(err)
		}
	}
	d.await(t, 2)
	requireReached(t, r, d, "2 UDP queries in flight")
}

func TestTheConfiguredSharedQueryLimitsMakeAQueryOverThemWait(t *testing.T) {
	t.Run("TCP and DoT", func(t *testing.T) {
		r, d := newLimitsRig(t, Limits{TCPQueries: 2})
		held := []net.Conn{dialPlainTCP(t, r.plain), dialPlainTCP(t, r.plain)}
		for _, c := range held {
			tcpSend(t, c, buildQuery(t, 1, "held.example.", true))
		}
		d.await(t, 2)
		over := dialDoT(t, r.dot, r.m, "") // the two share the limit
		tcpSend(t, over, buildQuery(t, 2, "over.example.", true))
		requireReached(t, r, d, "2 TCP and DoT queries in flight")
		d.release()
		for _, c := range append(held, over) {
			tcpReply(t, c) // the one that waited is answered too
		}
	})
	t.Run("DoH and DoQ", func(t *testing.T) {
		r, d := newLimitsRig(t, Limits{MuxQueries: 2})
		c := dialDoQ(t, r.doq, r.m, "")
		for range 2 {
			sendDoQ(t, c.stream(), doqQuery(t, "held.example."))
		}
		d.await(t, 2)
		answered := make(chan error, 1)
		wire := buildQuery(t, 0, "over.example.", true)
		go func() { _, err := dohExchange(r, wire); answered <- err }() // the two share the limit
		requireReached(t, r, d, "2 DoH and DoQ queries in flight")
		d.release()
		select {
		case err := <-answered:
			if err != nil {
				t.Fatalf("the DoH query that waited: %v", err)
			}
		case <-time.After(watchdog):
			t.Fatal("STUCK/ENVIRONMENT: the DoH query that waited was never answered")
		}
	})
}

func TestTheConfiguredConnectionLimitsRefuseTheConnectionOverThem(t *testing.T) {
	t.Run("TCP and DoT", func(t *testing.T) {
		r, _ := newLimitsRig(t, Limits{TCPConns: 2})
		dialDoT(t, r.dot, r.m, "") // the two share the limit
		c := dialPlainTCP(t, r.plain)
		tcpSend(t, c, buildQuery(t, 1, "free.example.", true))
		tcpReply(t, c)
		requireTCPClosed(t, dialPlainTCP(t, r.plain))
	})
	t.Run("DoH", func(t *testing.T) {
		r, _ := newLimitsRig(t, Limits{DoHConns: 2})
		dialPlainTCP(t, r.doh)
		dialPlainTCP(t, r.doh)
		requireTCPClosed(t, dialPlainTCP(t, r.doh)) // accepted in order, so the two before it are counted
	})
	t.Run("DoQ", func(t *testing.T) {
		r, _ := newLimitsRig(t, Limits{DoQConns: 2})
		dialDoQ(t, r.doq, r.m, "")
		dialDoQ(t, r.doq, r.m, "")
		requireDoQRefusedBeforeTheHandshake(t, r.doq, r.m, "")
	})
}

func TestTheConfiguredLimitPerConnectionHoldsOnEveryTransport(t *testing.T) {
	r, d := newLimitsRig(t, Limits{ConnQueries: 2})
	if got := dohMaxStreams(t, r.doh, r.m); got != 2 {
		t.Errorf("a DoH client is told it may open %d streams, want 2", got)
	}
	c := dialDoQ(t, r.doq, r.m, "")
	for range 2 {
		sendDoQ(t, c.stream(), doqQuery(t, "held.example."))
	}
	d.await(t, 2)
	if s, err := c.conn.OpenStream(); err == nil {
		t.Errorf("a third DoQ stream (%d) was opened while 2 are in flight", s.StreamID())
	}
	d.release()
	eventually(t, "the DoQ queries to finish", func() bool { return d.inFlight.Load() == 0 })

	// Given one TCP connection with 40 queries sent at once: they are all answered, never more than 2 in flight
	d.peak.Store(0)
	tcp := dialPlainTCP(t, r.plain)
	var burst []byte
	for id := range uint16(40) {
		burst = append(burst, framed(buildQuery(t, id+1, "slow.example.", true))...)
	}
	if _, err := tcp.Write(burst); err != nil {
		t.Fatal(err)
	}
	for range 40 {
		tcpReply(t, tcp)
	}
	if got := d.peak.Load(); got != 2 {
		t.Errorf("at most %d queries of one TCP connection were in flight at once, want 2", got)
	}
	if got := r.g.srv.g.doqQUICConfig().MaxConnectionReceiveWindow; got != 2*65535 {
		t.Errorf("a DoQ connection's receive window is %d bytes, want one message for each of its 2 streams", got)
	}
}

func TestTheConfiguredIdleTimeoutClosesAnIdleConnection(t *testing.T) {
	const idle = 300 * time.Millisecond
	r, _ := newLimitsRig(t, Limits{Idle: idle})
	t.Run("TCP", func(t *testing.T) { requireTCPClosed(t, dialPlainTCP(t, r.plain)) })
	t.Run("DoT", func(t *testing.T) { requireTCPClosed(t, dialDoT(t, r.dot, r.m, "")) })
	t.Run("DoQ", func(t *testing.T) { requireConnClosed(t, dialDoQ(t, r.doq, r.m, "").conn, doqNoError) })
	t.Run("DoH", func(t *testing.T) {
		c := tls.Client(dialPlainTCP(t, r.doh), r.m.clientConfig("http/1.1"))
		if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		in := bufio.NewReader(c)
		resp, err := http.ReadResponse(in, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = c.SetReadDeadline(time.Now().Add(watchdog))
		if _, err := in.ReadByte(); !errors.Is(err, io.EOF) {
			t.Fatalf("an idle DoH connection ended with %v, want it closed by the gateway", err)
		}
	})
}

// The handshake keeps its own limit of 10 s: a shorter idle timeout does not cut a slow DoH handshake off.
func TestAShortIdleTimeoutLeavesTheDoHHandshakeItsTime(t *testing.T) {
	r, _ := newLimitsRig(t, Limits{Idle: 100 * time.Millisecond})
	c := dialPlainTCP(t, r.doh)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a DoH connection that had not sent its handshake ended with %v within a second, want it kept", err)
	}
}

// A longer idle timeout holds on DoQ too: QUIC's own idle timeout, which ends a silent client's connection, follows it.
func TestALongerIdleTimeoutIsQUICsOwnToo(t *testing.T) {
	r, _ := newLimitsRig(t, Limits{Idle: 5 * time.Minute})
	if got := r.g.srv.g.doqQUICConfig().MaxIdleTimeout; got != 5*time.Minute {
		t.Errorf("QUIC's idle timeout is %s, want the configured 5m0s", got)
	}
}

// A limit left at zero is its default, whatever others are set.
func TestALimitNotSetIsItsDefault(t *testing.T) {
	r, _ := newLimitsRig(t, Limits{DoHConns: 2})
	if got := dohMaxStreams(t, r.doh, r.m); got != 32 {
		t.Errorf("a DoH client is told it may open %d streams, want the default 32", got)
	}
	dialDoQ(t, r.doq, r.m, "")
	c := dialPlainTCP(t, r.plain)
	for range 3 {
		tcpSend(t, c, buildQuery(t, 1, "free.example.", true))
		tcpReply(t, c)
	}
	if strings.Contains(r.logs.text(), "limit of") {
		t.Errorf("a limit that was not set was reached:\n%s", r.logs.text())
	}
}
