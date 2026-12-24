package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// A deny served while a client is connected ends that client's connection at once, on every transport that holds one,
// whether or not the client sends anything: the deny is how the admin takes a slot back. A refused client keeps its
// connection and gets REFUSED per query, and a trusted front end, which carries other clients, keeps its connection.

func streamName(dot bool) string {
	if dot {
		return "dot"
	}
	return "tcp"
}

// streamDialer dials r's plain TCP listener, or for dot a DoT listener it starts, from a source address ("" = the default).
func streamDialer(t *testing.T, r *rig, dot bool) func(source string) net.Conn {
	t.Helper()
	if !dot {
		return r.tcpClient
	}
	m := newTLSMaterial(t)
	addr := r.serveDoT(m)
	return func(source string) net.Conn { return dialDoT(t, addr, m, source) }
}

func TestDenyEndsOpenTCPAndDoTConnectionsThatSendNothing(t *testing.T) {
	for _, dot := range []bool{false, true} {
		t.Run(streamName(dot), func(t *testing.T) {
			r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
			r.autoAnswer(echoAnswer)
			dial := streamDialer(t, r, dot)
			denied, refused := dial("127.0.0.1"), dial("127.0.0.2")
			for i, c := range []net.Conn{denied, refused} {
				query := buildQuery(t, uint16(i+1), "example.", true)
				tcpSend(t, c, query)
				if reply := tcpReply(t, c); len(reply) < 12 || binary.BigEndian.Uint16(reply) != uint16(i+1) {
					t.Fatalf("before the change: reply %x, want the answer to query %d", reply, i+1)
				}
				r.nextQuery()
			}

			rewriteACL(t, r, "access-control: 127.0.0.1/32 deny\naccess-control: 127.0.0.2/32 refuse\n")
			requireHungUp(t, denied, "the deny, with nothing sent")

			query := buildQuery(t, 3, "refused.example.", true)
			tcpSend(t, refused, query)
			requireRefused(t, query, tcpReply(t, refused))
			r.requireNoOtherQuery()
		})
	}
}

// A deny ends a TCP or DoT connection that waits with its pipeline full and gives up the queries the decider still holds:
// what they forward from then on fails at once, so they end and the connection's slot is freed, instead of running on for
// a client that is gone. A DoT session ends with close_notify while the decider still holds them.
func TestDenyGivesUpTheQueriesOfAConnectionWaitingWithItsPipelineFull(t *testing.T) {
	for _, dot := range []bool{false, true} {
		t.Run(streamName(dot), func(t *testing.T) {
			r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
			var c net.Conn
			var tap *tapConn
			if dot {
				c, tap = dialTappedDoT(t, r)
			} else {
				c = r.tcpClient("127.0.0.1")
			}
			held := make([]decidedQuery, 0, r.g.limits.ConnQueries)
			for i := range r.g.limits.ConnQueries {
				tcpSend(t, c, buildQuery(t, uint16(i+1), "held.example.", true))
				held = append(held, r.recvQuery()) // the decider holds it
			}
			tcpSend(t, c, buildQuery(t, uint16(r.g.limits.ConnQueries+1), "unread.example.", true)) // not read: the pipeline is full
			if n := r.g.tcpConns.Load(); n != 1 {
				t.Fatalf("before the deny: %d TCP and DoT slots are held, want the connection's 1", n)
			}

			rewriteACL(t, r, "access-control: 127.0.0.1/32 deny\n")
			requireHungUp(t, c, "the deny, with its pipeline full")
			if dot {
				if types := recordTypes(t, tap.bytes()); len(types) == 0 || types[len(types)-1] != tlsAlertRecord {
					t.Fatalf("the denied DoT connection ended after %v TLS records with no alert last while the decider holds its "+
						"queries: close_notify was not sent", types)
				}
			}
			for _, q := range held {
				r.p.forward(q.id, q.wire)
				if e := r.p.recvEvent(); e.reply != nil {
					t.Fatalf("after the deny a held query still forwarded and got %d bytes back: its work was not given up", len(e.reply))
				}
				r.p.drop(q.id)
			}
			eventually(t, "the denied connection's slot to be freed", func() bool { return r.g.tcpConns.Load() == 0 })
		})
	}
}

// A deny of a DoT connection that is reading its next query while the decider holds an earlier one ends the session with
// close_notify at once, not once the decider gives the query back.
func TestDenyEndsADoTSessionReadingItsNextQueryWithCloseNotifyWhileAQueryIsHeld(t *testing.T) {
	r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
	c, tap := dialTappedDoT(t, r)
	tcpSend(t, c, buildQuery(t, 1, "held.example.", true))
	held := r.recvQuery() // the decider holds it; the connection reads on

	rewriteACL(t, r, "access-control: 127.0.0.1/32 deny\n")
	requireHungUp(t, c, "the deny, with a query held")
	if types := recordTypes(t, tap.bytes()); len(types) == 0 || types[len(types)-1] != tlsAlertRecord {
		t.Fatalf("the denied DoT connection ended after %v TLS records with no alert last while the decider holds a query: "+
			"close_notify was not sent", types)
	}
	r.p.drop(held.id)
	eventually(t, "the denied connection's slot to be freed", func() bool { return r.g.tcpConns.Load() == 0 })
}

// A DoT client that half-closes is still owed the answer to its held query, so the connection waits for it; a deny served
// during that wait ends the session with close_notify at once, not once the decider gives the query back.
func TestDenyEndsAHalfClosedDoTSessionWaitingForItsHeldQueryWithCloseNotify(t *testing.T) {
	r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
	c, tap := dialTappedDoT(t, r)
	tcpSend(t, c, buildQuery(t, 1, "held.example.", true))
	held := r.recvQuery() // the decider holds it
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the gateway reads the end and waits for the held query; nothing it does can be seen

	rewriteACL(t, r, "access-control: 127.0.0.1/32 deny\n")
	requireHungUp(t, c, "the deny, while the half-closed connection waits for its held query")
	if types := recordTypes(t, tap.bytes()); len(types) == 0 || types[len(types)-1] != tlsAlertRecord {
		t.Fatalf("the denied half-closed DoT connection ended after %v TLS records with no alert last while the decider holds "+
			"its query: close_notify was not sent", types)
	}
	r.p.drop(held.id)
	eventually(t, "the denied connection's slot to be freed", func() bool { return r.g.tcpConns.Load() == 0 })
}

func TestDenyEndsOpenDoHConnectionsButNotATrustedFrontEnds(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			const frontEnd = "127.0.0.6"
			r, m, addr := newDoHRig(t, frontEnd)
			r.autoAnswer(echoAnswer)
			direct := newDoHClient(t, addr, m, dohOptions{source: clientAllowed, h2: h2})
			front := newDoHClient(t, addr, m, dohOptions{source: frontEnd, h2: h2})
			if resp, _ := direct.do(direct.get(dnsParam(buildQuery(t, 0, "direct.example.", true)))); resp.StatusCode != 200 {
				t.Fatalf("before the deny: the direct client got status %d, want 200", resp.StatusCode)
			}
			if resp, _ := front.do(front.get(dnsParam(buildQuery(t, 0, "front.example.", true)), "X-Forwarded-For", "192.0.2.7")); resp.StatusCode != 200 {
				t.Fatalf("before the deny: the front end got status %d, want 200", resp.StatusCode)
			}
			r.nextQuery()
			r.nextQuery()
			if n := r.g.dohConns.n.Load(); n != 2 {
				t.Fatalf("before the deny: %d DoH connection slots held, want 2 (the direct client's and the front end's)", n)
			}

			rewriteACL(t, r, aclMixed+"access-control: "+clientAllowed+"/32 deny\naccess-control: "+frontEnd+"/32 deny\n")
			deadline := time.Now().Add(watchdog)
			for r.g.dohConns.n.Load() != 1 {
				if time.Now().After(deadline) {
					t.Fatalf("%s after the deny the gateway holds %d DoH connection slots, want 1: the front end's alone",
						watchdog, r.g.dohConns.n.Load())
				}
				time.Sleep(time.Millisecond)
			}

			reused := false
			trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}
			req := front.get(dnsParam(buildQuery(t, 0, "after.example.", true)), "X-Forwarded-For", "192.0.2.7")
			if resp, _ := front.do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace))); resp.StatusCode != http.StatusOK {
				t.Fatalf("after the deny of its own address the front end got status %d, want 200 for the allowed client it names", resp.StatusCode)
			}
			if !reused {
				t.Fatal("the trusted front end had to connect again: the deny of its own address ended the connection that carries its clients")
			}
			r.nextQuery()
		})
	}
}

// A DoQ client that opens no stream and keeps its connection up with PINGs is ended by the deny all the same.
func TestDenyEndsAStreamlessDoQConnectionKeptUpByPings(t *testing.T) {
	r, m, addr := newDoQRig(t, rigConfig{})
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(clientAllowed)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	conn, err := quic.Dial(ctx, udp, net.UDPAddrFromAddrPort(addr), doqConfig(m), &quic.Config{MaxIdleTimeout: time.Minute, KeepAlivePeriod: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("DoQ connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test over") })
	eventually(t, "the connection to be served", func() bool { return r.g.doqConns.n.Load() == 1 })
	// The deny must find the connection served, past its own check at the start: listed for a later deny to end it
	for deadline := time.Now().Add(watchdog); peersListed(r.g) != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the served DoQ connection was not listed %s after it was admitted (%d listed): a later deny cannot end it", watchdog, peersListed(r.g))
		}
	}

	rewriteACL(t, r, aclMixed+"access-control: "+clientAllowed+"/32 deny\n")
	select {
	case <-conn.Context().Done():
	case <-time.After(watchdog):
		t.Fatalf("the denied DoQ connection was still up %s after the deny: its PINGs keep it and its slot (%d held)", watchdog, r.g.doqConns.n.Load())
	}
	requireConnClosed(t, conn, rfcDoQRequestCancelled)
	eventually(t, "the denied connection to free its slot", func() bool { return r.g.doqConns.n.Load() == 0 })
}

// dialTappedDoT is a TLS 1.2 DoT client of a DoT listener it starts on r, from 127.0.0.1, whose record types tap shows.
func dialTappedDoT(t *testing.T, r *rig) (*tls.Conn, *tapConn) {
	t.Helper()
	m := newTLSMaterial(t)
	addr := r.serveDoT(m)
	raw, err := net.DialTimeout("tcp4", addr.String(), watchdog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	tap := &tapConn{Conn: raw}
	conf := m.clientConfig()
	conf.MaxVersion = tls.VersionTLS12 // record types in the clear
	c := tls.Client(tap, conf)
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	return c, tap
}
