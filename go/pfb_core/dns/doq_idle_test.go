package dns

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// dialDoQPinging connects with a keepalive far shorter than the gateway's idle limit: the client sends a packet,
// a PING when it has nothing else, every few milliseconds, which resets QUIC's idle timer on both ends.
func dialDoQPinging(t *testing.T, addr netip.AddrPort, m tlsMaterial) *doqClient {
	t.Helper()
	udp, err := net.ListenUDP(ipFamily("udp", addr), &net.UDPAddr{IP: net.ParseIP(clientAllowed)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	conn, err := quic.Dial(ctx, udp, net.UDPAddrFromAddrPort(addr), doqConfig(m),
		&quic.Config{MaxIdleTimeout: time.Minute, KeepAlivePeriod: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("DoQ connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test over") })
	return &doqClient{t: t, conn: conn}
}

// #5250: a DoQ connection whose client sends PINGs and opens no stream is closed once the idle limit (tcpIdle, as for
// TCP and DoT) passes, and gives its connection slot back. Queries reset the limit, as they do on TCP: a connection
// that asks something within each idle limit stays up. A slot kept by PINGs is one a client the ACL denied after it
// connected could keep, and one client can hold all 128 of them. QUIC's own idle timeout is 30 s, longer than the
// wait below, so a gateway that leaves the connection to it fails here.
func TestADoQConnectionThatOpensNoStreamIsClosedAfterTheIdleLimitWhateverItSends(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	const idle = 200 * time.Millisecond
	r.g.tcpIdle = idle
	m := newTLSMaterial(t)
	addr := r.serveDoQ(m)
	r.autoAnswer(echoAnswer)
	c := dialDoQPinging(t, addr, m)

	for i := range 5 { // 5 queries half an idle limit apart: 2.5 idle limits in all
		c.query(doqQuery(t, "keep.example."))
		time.Sleep(idle / 2)
		if c.conn.Context().Err() != nil {
			t.Fatalf("a connection that asked something every %s was closed after query %d; only a connection idle for %s is", idle/2, i+1, idle)
		}
	}

	select {
	case <-c.conn.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatalf("a DoQ connection that only sends PINGs is still open %s after its last query, past the %s idle limit", 3*time.Second, idle)
	}
	eventually(t, "the idle connection's slot to be freed", func() bool { return r.g.doqConns.n.Load() == 0 })
}

// A query still being answered when the idle limit passes is answered, as on TCP: the gateway waits for the streams it
// accepted before it closes the connection.
func TestADoQQueryStillBeingAnsweredWhenTheIdleLimitPassesIsAnswered(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	r.g.tcpIdle = 100 * time.Millisecond
	m := newTLSMaterial(t)
	addr := r.serveDoQ(m)
	release := make(chan struct{})
	r.autoAnswer(func(q decidedQuery) []byte {
		<-release
		return echoAnswer(q)
	})
	c := dialDoQ(t, addr, m, clientAllowed)
	query := doqQuery(t, "slow.example.")
	got := make(chan []byte, 1)
	go func() {
		s := c.stream()
		sendDoQ(t, s, query)
		data, err := readDoQ(t, s)
		if err != nil && !errors.Is(err, io.EOF) {
			got <- nil
			return
		}
		got <- unframe(t, data)
	}()
	_ = r.nextQuery()
	time.Sleep(3 * r.g.tcpIdle)
	close(release)
	select {
	case reply := <-got:
		if want := withID0(echoWithQR(seenQuery{wire: query})[0]); !bytes.Equal(reply, want) {
			t.Fatalf("reply %x, want the decider's answer with Message ID 0: %x", reply, want)
		}
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: a query still being answered when the idle limit passed got no reply")
	}
}
