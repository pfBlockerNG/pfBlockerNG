package forward

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#6667, RFC 7766 6.2.3): a server closes connections that nothing uses.
//
// Given a client that keeps some connections to a server, when the server closes them all, then the next query is answered, over one new
// connection after one kept one, and no closed one is left for a later query; and when the server closes the new one too, the query fails
// without another.
func TestAQueryAfterTheServerClosedTheKeptConnectionsOpensOneNew(t *testing.T) {
	for _, answers := range []bool{true, false} {
		for _, kept := range []int{0, 1, 2, 4} {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			server := &plainServer{}
			server.answer(aRecord("192.0.2.1", 60))
			var opened atomic.Int32
			go func() {
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					opened.Add(1)
					if answers {
						go serveStream(conn, server)
					} else {
						_ = conn.Close()
					}
				}
			}()
			c := newStream(netip.MustParseAddrPort(l.Addr().String()), nil, watchdog)
			t.Cleanup(c.close)
			for range kept {
				ours, theirs := net.Pipe()
				go func() { // as TCP does it: the query is still written, and the read of the reply ends
					_, _ = theirs.Read(make([]byte, 512))
					_ = theirs.Close()
				}()
				c.idle <- ours
			}
			_, err = c.exchange(t.Context(), query(t, "www.example.", dnsmessage.TypeA, false, false))
			left := 0
			if answers {
				left = 1 // the new one
			}
			if (err == nil) != answers || opened.Load() != 1 || len(c.idle) != left {
				t.Errorf("%d kept connections, all closed, and a server that answers %t: %v after %d new connections with %d kept now, want one and %d", kept, answers, err, opened.Load(), len(c.idle), left)
			}
		}
	}
}
