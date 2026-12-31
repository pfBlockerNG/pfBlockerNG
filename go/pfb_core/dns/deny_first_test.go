package dns

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

// The Resolver ACL's deny is judged before anything about the packet: a denied client is hung up on whatever it sends,
// a runt or a response included. A refused client keeps what it had: a packet that is not a query is dropped unanswered
// (a reply to a response could loop), and a query is answered REFUSED.

// Frames that are not queries: no header at all, a header one byte short, and a response (QR set).
func nonQueryFrames(t *testing.T) map[string][]byte {
	t.Helper()
	response := buildQuery(t, 0x4242, "example.", true)
	response[2] |= 0x80
	return map[string][]byte{"empty": {}, "11 bytes": make([]byte, 11), "response": response}
}

func TestScreenHangsUpOnADeniedClientWhateverItSends(t *testing.T) {
	acl := &ACL{}
	acl.Set(aclRows(t, aclMixed))
	g := newGateway(acl, nil, nil, time.Second, func(string, ...any) {})
	local := netip.MustParseAddr("127.0.0.1")
	query := buildQuery(t, 0x6666, "example.", true)
	frames := nonQueryFrames(t)
	frames["query"] = query
	for name, wire := range frames {
		if disp, reply := g.screen(netip.MustParseAddr(clientDenied), local, local, clientTCP, wire); disp != hangUp || reply != nil {
			t.Errorf("denied client, %s: screen = (%d, %x), want hangUp (%d) and no reply", name, disp, reply, hangUp)
		}
	}
	for name, wire := range nonQueryFrames(t) {
		if disp, reply := g.screen(netip.MustParseAddr(clientRefused), local, local, clientTCP, wire); disp != discard || reply != nil {
			t.Errorf("refused client, %s: screen = (%d, %x), want discard (%d) and no reply", name, disp, reply, discard)
		}
	}
	disp, reply := g.screen(netip.MustParseAddr(clientRefused), local, local, clientTCP, query)
	if disp != replyNow {
		t.Fatalf("refused client, query: disposition %d, want replyNow (%d)", disp, replyNow)
	}
	requireRefused(t, query, reply)
}

// A TCP or DoT client that the admin denies after it connected loses its connection at its next frame, whether or not
// that frame is a query.
func TestDeniedTCPAndDoTClientIsHungUpOnByAFrameThatIsNotAQuery(t *testing.T) {
	for _, dot := range []bool{false, true} {
		for name, frame := range nonQueryFrames(t) {
			t.Run(streamName(dot)+"/"+name, func(t *testing.T) {
				r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
				r.autoAnswer(echoAnswer)
				c := streamDialer(t, r, dot)("")
				query := buildQuery(t, 1, "example.", true)
				tcpSend(t, c, query)
				if reply := tcpReply(t, c); len(reply) < 12 || binary.BigEndian.Uint16(reply) != 1 {
					t.Fatalf("before the deny: reply %x, want the answer to query 1", reply)
				}
				r.nextQuery()
				serveRowsUnannounced(t, r.g.acl, "access-control: 127.0.0.1/32 deny\n") // the frame, not the change, meets the deny
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(frame))), frame...))
				requireHungUp(t, c, "a frame that is not a query")
				r.requireNoOtherQuery()
			})
		}
	}
}

// requireHungUp asserts that the gateway ended c without sending it anything.
func requireHungUp(t *testing.T, c net.Conn, after string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(watchdog))
	n, err := c.Read(make([]byte, 1))
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the denied client's connection was still open %s after %s: the deny did not end it", watchdog, after)
	}
	if n != 0 || !isClosed(err) {
		t.Fatalf("after %s the denied client must be hung up on silently: read %d bytes, err=%v", after, n, err)
	}
}

// A denied client behind a trusted front end that sends no query has its request aborted, as a denied query has, and
// gets no 400; an allowed client sending the same gets the 400.
func TestDoHRequestOfADeniedClientThatIsNotAQueryIsAbortedNotAnswered(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			r, m, addr := newDoHRig(t, "127.0.0.1")
			r.autoAnswer(echoAnswer)
			for name, frame := range nonQueryFrames(t) {
				allowed := newDoHClient(t, addr, m, dohOptions{h2: h2})
				resp, _ := allowed.do(allowed.get(dnsParam(frame), "X-Forwarded-For", clientAllowed))
				if resp.StatusCode != 400 {
					t.Fatalf("%s from an allowed client: status %d, want 400", name, resp.StatusCode)
				}
				denied := newDoHClient(t, addr, m, dohOptions{h2: h2})
				if resp, err := denied.http.Do(denied.get(dnsParam(frame), "X-Forwarded-For", clientDenied)); err == nil {
					resp.Body.Close()
					t.Fatalf("%s from a denied client got a response (status %d): the request must be aborted", name, resp.StatusCode)
				}
			}
			r.requireNoOtherQuery()
		})
	}
}
