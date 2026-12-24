package dns

import (
	"bytes"
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2MaxWindow is the largest flow-control window HTTP/2 allows (RFC 9113 6.9.1).
const h2MaxWindow = 1<<31 - 1

// rawH2 is an HTTP/2 client written frame by frame, so a test decides when it reads and how much it lets the server
// send.
type rawH2 struct {
	t *testing.T
	f *http2.Framer
}

// dialRawH2 connects from clientAllowed over TLS with ALPN h2 and sends the preface and its settings: every stream may
// receive streamWindow bytes, the connection as a whole the most HTTP/2 allows. rcvBuf > 0 asks for a socket receive
// buffer of about that size (the kernel adjusts it), so a client that does not read soon holds back what the server
// writes.
func dialRawH2(t *testing.T, addr netip.AddrPort, m tlsMaterial, streamWindow uint32, rcvBuf int) *rawH2 {
	t.Helper()
	raw, err := (&net.Dialer{Timeout: watchdog, LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientAllowed)}}).Dial("tcp4", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if rcvBuf > 0 {
		if err := raw.(*net.TCPConn).SetReadBuffer(rcvBuf); err != nil {
			t.Fatal(err)
		}
	}
	c := tls.Client(raw, m.clientConfig("h2"))
	_ = c.SetDeadline(time.Now().Add(watchdog))
	if err := c.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("negotiated %q, want h2", p)
	}
	if _, err := c.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	h := &rawH2{t: t, f: http2.NewFramer(c, c)}
	h.check(h.f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: streamWindow}))
	h.windowUpdate(0, h2MaxWindow-65535) // the connection window starts at 65535 (RFC 9113 6.9.2)
	return h
}

func (h *rawH2) check(err error) {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
}

func (h *rawH2) windowUpdate(stream, increment uint32) {
	h.t.Helper()
	h.check(h.f.WriteWindowUpdate(stream, increment))
}

// get opens stream with a DoH GET of wire.
func (h *rawH2) get(stream uint32, wire []byte) {
	h.t.Helper()
	h.check(h.tryGet(stream, wire))
}

// tryGet is get, returning the error of the write.
func (h *rawH2) tryGet(stream uint32, wire []byte) error {
	h.t.Helper()
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: dnsParam(wire)},
	} {
		h.check(enc.WriteField(f))
	}
	return h.f.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true})
}

// readData reads frames until stream has carried want bytes of DATA, or has ended (end), and returns what it carried.
func (h *rawH2) readData(stream uint32, want int) (data []byte, end bool) {
	h.t.Helper()
	for len(data) < want {
		frame, err := h.f.ReadFrame()
		if err != nil {
			h.t.Fatalf("STUCK/ENVIRONMENT: reading stream %d after %d of %d bytes: %v", stream, len(data), want, err)
		}
		if frame.Header().StreamID != stream {
			continue
		}
		switch f := frame.(type) {
		case *http2.RSTStreamFrame:
			h.t.Fatalf("the server reset stream %d after %d of %d bytes", stream, len(data), want)
		case *http2.DataFrame:
			data = append(data, f.Data()...)
			if f.StreamEnded() {
				return data, true
			}
		case *http2.HeadersFrame:
			if f.StreamEnded() {
				return data, true
			}
		}
	}
	return data, false
}

// Over HTTP/2 the server's WriteTimeout runs per stream, so it is not what ends a connection whose client stops
// reading: the stream resets it queues wait behind a write the client does not read. The client below asks for replies
// of 60000 bytes and reads nothing, with its windows open, so only the socket buffers on the path hold the replies back.
// The first replies fit in those buffers, and their streams end, so the client keeps opening streams, one at a time: a
// stream the gateway takes reaches the decider, and one it refuses, while 32 are open, never does. Once the buffers are
// full, 32 writes wait and every new stream is refused. Once the gateway cannot write to the connection for the idle
// timeout, it closes it, and the connection's slot goes back.
func TestADoHConnectionOverHTTP2WhoseClientStopsReadingIsClosedAfterTheIdleTimeout(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed, tcpIdle: time.Second}) // the TLS handshake has to end within it too
	r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), make([]byte, 60000)...) })
	m := newTLSMaterial(t)
	h := dialRawH2(t, r.serveDoH(m), m, h2MaxWindow, 4096)

	// Given streams opened until more than the connection's 32 have been taken and then 10 in a row are refused: 32
	// writes then wait for a client that does not read.
	taken, refused := 0, 0
	for i := uint32(0); refused < 10 || taken <= maxConnQueries; i++ {
		if i == 300 {
			t.Fatalf("the gateway took %d streams of 60000-byte replies and did not then refuse 10 in a row", taken)
		}
		if h.tryGet(2*i+1, buildQuery(t, 0, "large.example.", true)) != nil {
			break // the gateway closed the connection already, which is what is checked below
		}
		select {
		case q := <-r.queries:
			if q.ip != clientAllowed {
				t.Fatalf("the decider saw a query from %s, want %s", q.ip, clientAllowed)
			}
			taken, refused = taken+1, 0
		case <-time.After(20 * time.Millisecond): // refused, or not yet taken: either way the gateway is not keeping up
			refused++
		}
	}

	// Then the connection is closed: a gateway with no bound on a write to the connection does not close it.
	eventually(t, "the HTTP/2 connection of a client that stopped reading to be closed", func() bool {
		return r.g.dohConns.n.Load() == 0
	})
}

// A DoH reply the client has not read yet holds no slot of the DoH and DoQ query budget: the query gives its slot back
// once its answer is ready, so a client that does not read its replies does not keep other clients' queries waiting.
// The reply is larger than the client's stream window and than the server's response buffer, so its write waits for the
// client.
func TestADoHReplyTheClientHasNotReadYetHoldsNoSlot(t *testing.T) {
	const window, padding, stream = 1024, 16 << 10, 1
	r := newRig(t, rigConfig{acl: aclMixed, tcpIdle: time.Hour})
	r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), make([]byte, padding)...) })
	m := newTLSMaterial(t)
	h := dialRawH2(t, r.serveDoH(m), m, window, 0)

	// Given a reply of which the client has been sent only what its window allows.
	query := buildQuery(t, 0, "large.example.", true)
	h.get(stream, query)
	head, end := h.readData(stream, window)
	if end {
		t.Fatalf("the reply ended after %d bytes, inside the client's window of %d: it does not wait for the client", len(head), window)
	}
	if q := r.nextQuery(); q.ip != clientAllowed {
		t.Fatalf("the decider saw the query from %s, want %s", q.ip, clientAllowed)
	}

	// Then the query holds no slot while its reply waits.
	if n := r.g.muxQueries.inFlight(); n != 0 {
		t.Fatalf("%d DoH and DoQ queries hold a slot while a reply waits for the client to read it, want 0", n)
	}

	// And the client still gets the whole reply once it reads it.
	h.windowUpdate(stream, h2MaxWindow-window)
	want := append(echoAnswer(decidedQuery{wire: query}), make([]byte, padding)...)
	rest, end := h.readData(stream, len(want)+1) // one byte past the reply: read on to its end
	if got := append(head, rest...); !end || !bytes.Equal(got, want) {
		t.Fatalf("the reply carried %d bytes (ended: %v), want the decider's answer of %d and its end", len(got), end, len(want))
	}
}
