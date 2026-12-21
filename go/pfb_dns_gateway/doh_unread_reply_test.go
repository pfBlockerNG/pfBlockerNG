package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// HTTP/2 frame types and flags the raw client below uses (RFC 9113 6).
const (
	h2Data, h2Headers, h2RSTStream, h2Settings, h2WindowUpdate = 0x0, 0x1, 0x3, 0x4, 0x8
	h2EndStream, h2EndHeaders                                  = 0x1, 0x4
	h2MaxWindow                                                = 1<<31 - 1
)

// rawH2 is an HTTP/2 client written frame by frame, so a test decides when it reads and how much it lets the server
// send.
type rawH2 struct {
	t *testing.T
	c *tls.Conn
}

// dialRawH2 connects from clientAllowed over TLS with ALPN h2 and sends the preface and its settings: every stream may
// receive streamWindow bytes, the connection as a whole the most HTTP/2 allows. rcvBuf > 0 caps the socket's receive
// buffer, so a client that does not read holds back what the server writes after that many bytes.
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
	h := &rawH2{t: t, c: c}
	h.write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	settings := binary.BigEndian.AppendUint16(nil, 0x4) // SETTINGS_INITIAL_WINDOW_SIZE
	settings = binary.BigEndian.AppendUint32(settings, streamWindow)
	h.frame(h2Settings, 0, 0, settings)
	h.windowUpdate(0, h2MaxWindow-65535) // the connection window starts at 65535 (RFC 9113 6.9.2)
	return h
}

func (h *rawH2) write(b []byte) {
	h.t.Helper()
	if _, err := h.c.Write(b); err != nil {
		h.t.Fatal(err)
	}
}

func (h *rawH2) frame(typ, flags byte, stream uint32, payload []byte) {
	h.t.Helper()
	if err := writeH2Frame(h.c, typ, flags, stream, payload); err != nil {
		h.t.Fatal(err)
	}
}

func (h *rawH2) windowUpdate(stream, increment uint32) {
	h.t.Helper()
	h.frame(h2WindowUpdate, 0, stream, binary.BigEndian.AppendUint32(nil, increment))
}

// get opens stream with a DoH GET of wire.
func (h *rawH2) get(stream uint32, wire []byte) {
	h.t.Helper()
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: dnsParam(wire)},
	} {
		if err := enc.WriteField(f); err != nil {
			h.t.Fatal(err)
		}
	}
	h.frame(h2Headers, h2EndHeaders|h2EndStream, stream, block.Bytes())
}

// readData reads frames until stream has carried want bytes of DATA, or has ended (end), and returns what it carried.
func (h *rawH2) readData(stream uint32, want int) (data []byte, end bool) {
	h.t.Helper()
	_ = h.c.SetReadDeadline(time.Now().Add(watchdog))
	for len(data) < want {
		typ, flags, sid, payload, err := readH2Frame(h.c)
		if err != nil {
			h.t.Fatalf("STUCK/ENVIRONMENT: reading stream %d after %d of %d bytes: %v", stream, len(data), want, err)
		}
		if sid != stream {
			continue
		}
		switch typ {
		case h2RSTStream:
			h.t.Fatalf("the server reset stream %d after %d of %d bytes", stream, len(data), want)
		case h2Data:
			data = append(data, payload...)
		}
		if flags&h2EndStream != 0 && (typ == h2Data || typ == h2Headers) {
			return data, true
		}
	}
	return data, false
}

// Over HTTP/2 the server's WriteTimeout runs per stream, so it is not what ends a connection whose client stops
// reading: the stream resets it queues wait behind a write the client does not read. The client below opens every
// stream it may, asks each for a reply of 60000 bytes and reads nothing, with its windows open, so only its socket
// buffers hold the replies back: 100 of them overflow every socket buffer on the path. Once the gateway cannot write to
// the connection for the idle timeout, it closes it, and the connection's slot and its address's share go back.
func TestADoHConnectionOverHTTP2WhoseClientStopsReadingIsClosedAfterTheIdleTimeout(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed, tcpIdle: 100 * time.Millisecond})
	r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), make([]byte, 60000)...) })
	m := newTLSMaterial(t)
	h := dialRawH2(t, r.serveDoH(m), m, h2MaxWindow, 4096)
	for i := range uint32(maxDoHStreams) {
		h.get(2*i+1, buildQuery(t, 0, "large.example.", true))
	}

	// Given every request answered by the decider, so the gateway has its replies to write.
	for range maxDoHStreams {
		if q := r.nextQuery(); q.ip != clientAllowed {
			t.Fatalf("the decider saw a query from %s, want %s", q.ip, clientAllowed)
		}
	}

	// Then the connection is closed: a gateway with no bound on a write to the connection does not close it.
	eventually(t, "the HTTP/2 connection of a client that stopped reading to be closed", func() bool {
		return r.g.dohConns.n.Load() == 0 && dohHeld(r.g, clientAllowed) == 0
	})
}

// slowDoHWindow is the stream window the slow client below grants. slowDoHPadding makes a reply larger than that, and
// still small enough for the server to hold whole in its response buffer, so writing it alone does not wait for the
// client.
const (
	slowDoHWindow   = 1024
	slowDoHPadding  = 2048
	slowDoHStreamID = 1
)

// sendSlowDoHQuery asks for a reply of more than slowDoHWindow bytes on a client that lets the server send only that
// many, reads them, and returns them with the reply the decider gave.
func sendSlowDoHQuery(t *testing.T, r *rig, h *rawH2) (got, want []byte) {
	t.Helper()
	query := buildQuery(t, 0, "large.example.", true)
	h.get(slowDoHStreamID, query)
	got, end := h.readData(slowDoHStreamID, slowDoHWindow)
	if end {
		t.Fatalf("the reply ended after %d bytes, inside the client's window of %d: it does not wait for the client", len(got), slowDoHWindow)
	}
	if q := r.nextQuery(); q.ip != clientAllowed {
		t.Fatalf("the decider saw the query from %s, want %s", q.ip, clientAllowed)
	}
	return got, append(echoAnswer(decidedQuery{wire: query}), make([]byte, slowDoHPadding)...)
}

// A DoH reply the client has not read yet still counts against the DoH and DoQ in-flight limit, as a DoQ reply does:
// the query keeps its place there, and its address's share, until the reply is written. Once the client has read the
// whole reply both are free again.
func TestADoHReplyTheClientHasNotReadYetKeepsItsInFlightPlace(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed, tcpIdle: time.Hour})
	r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), make([]byte, slowDoHPadding)...) })
	m := newTLSMaterial(t)
	h := dialRawH2(t, r.serveDoH(m), m, slowDoHWindow, 0)

	// Given a reply of which the client has been sent only what its window allows.
	head, want := sendSlowDoHQuery(t, r, h)

	// Then the query still holds its place and its address's share.
	if n := r.g.muxInflight.Load(); n != 1 {
		t.Fatalf("%d DoH and DoQ queries counted in flight while a reply of %d bytes waits for the client to read it, want 1", n, len(want))
	}
	if n := muxHeld(r.g, clientAllowed); n != 1 {
		t.Fatalf("the client address holds %d of its share of the DoH and DoQ queries while its reply waits, want 1", n)
	}

	// When the client lets the rest come and reads it, both are given back by the time the reply ends.
	h.windowUpdate(slowDoHStreamID, h2MaxWindow-slowDoHWindow)
	rest, end := h.readData(slowDoHStreamID, len(want)+1)
	if got := append(head, rest...); !end || !bytes.Equal(got, want) {
		t.Fatalf("the reply carried %d bytes (ended: %v), want the decider's answer of %d and its end", len(got), end, len(want))
	}
	if n := r.g.muxInflight.Load(); n != 0 {
		t.Fatalf("%d DoH and DoQ queries counted in flight after the client read its reply, want 0", n)
	}
	if n := muxHeld(r.g, clientAllowed); n != 0 {
		t.Fatalf("the client address holds %d of its share after reading its reply, want 0", n)
	}
}

// A reply whose stream the client resets before reading it gives back the place and the share too.
func TestADoHReplyWhoseStreamTheClientResetsGivesBackItsInFlightPlace(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed, tcpIdle: time.Hour})
	r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), make([]byte, slowDoHPadding)...) })
	m := newTLSMaterial(t)
	h := dialRawH2(t, r.serveDoH(m), m, slowDoHWindow, 0)
	sendSlowDoHQuery(t, r, h)
	if n, share := r.g.muxInflight.Load(), muxHeld(r.g, clientAllowed); n != 1 || share != 1 {
		t.Fatalf("while the reply waits, %d DoH and DoQ queries are counted in flight and the address holds %d of its share, want 1 and 1", n, share)
	}

	h.frame(h2RSTStream, 0, slowDoHStreamID, binary.BigEndian.AppendUint32(nil, 0x8)) // CANCEL
	eventually(t, "the reply whose stream the client reset to give back its place and its address's share", func() bool {
		return r.g.muxInflight.Load() == 0 && muxHeld(r.g, clientAllowed) == 0
	})
}
