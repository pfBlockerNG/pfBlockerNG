package dns

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

const tlsApplicationDataRecord = 23 // RFC 5246 6.2.1: the content type of application data (a reply)

// A connection ends the same way whichever reaches it first, the deny or its next query: once a deny ends it, nothing
// more is written to it. Here the next query meets the new rows before the deny reaches the connection, so the query's
// own check hangs up while the decider still holds an earlier query; the answer the decider then gives that query is not
// sent. A DoT connection still ends with close_notify.
func TestAQueryScreenedAsDeniedEndsItsConnectionWithNoReplyToWhatIsInFlight(t *testing.T) {
	for _, dot := range []bool{false, true} {
		t.Run(streamName(dot), func(t *testing.T) {
			r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
			var c net.Conn
			var tap *tapConn
			if dot {
				m := newTLSMaterial(t)
				addr := r.serveDoT(m)
				raw, err := net.DialTimeout("tcp4", addr.String(), watchdog)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = raw.Close() })
				tap = &tapConn{Conn: raw}
				conf := m.clientConfig()
				conf.MaxVersion = tls.VersionTLS12 // record types in the clear
				tc := tls.Client(tap, conf)
				if err := tc.Handshake(); err != nil {
					t.Fatal(err)
				}
				c = tc
			} else {
				c = r.tcpClient("127.0.0.1")
			}
			tcpSend(t, c, buildQuery(t, 1, "held.example.", true))
			held := r.recvQuery() // the decider holds it

			serveRowsUnannounced(t, r.g.acl, "access-control: 127.0.0.0/8 deny\n")
			tcpSend(t, c, buildQuery(t, 2, "denied.example.", true))
			// Once query 2's check has hung up, the connection's work is ended: a forward of the held query fails
			eventually(t, "the hang-up to end the connection's work", func() bool {
				r.p.forward(held.id, held.wire)
				return r.p.recvEvent().reply == nil
			})
			r.p.answer(held.id, echoAnswer(held)) // the decider answers the held query after all

			_ = c.SetReadDeadline(time.Now().Add(watchdog))
			n, err := io.Copy(io.Discard, c)
			if n != 0 {
				t.Fatalf("the connection hung up by its query's check wrote %d bytes: the query the decider held was answered", n)
			}
			if err != nil && !isClosed(err) {
				t.Fatalf("the connection ended with %v, want a close", err)
			}
			if !dot {
				return
			}
			if err != nil {
				t.Fatalf("the DoT connection ended with %v, want a clean close", err)
			}
			types := recordTypes(t, tap.bytes())
			for _, ty := range types {
				if ty == tlsApplicationDataRecord {
					t.Fatalf("the gateway sent records %v: a reply went out after the deny", types)
				}
			}
			if len(types) == 0 || types[len(types)-1] != tlsAlertRecord {
				t.Fatalf("the gateway closed the connection after %v TLS records with no alert last: close_notify was not sent", types)
			}
		})
	}
}
