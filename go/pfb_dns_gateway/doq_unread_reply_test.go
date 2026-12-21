package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// slowReaderWindow is the stream receive window of a client that reads its replies slowly: far less than one reply of
// largeReplyPadding bytes, so the gateway's write of such a reply waits for the client to read.
const (
	slowReaderWindow  = 1024
	largeReplyPadding = 16 << 10
)

// dialSlowDoQ connects from source with a stream receive window of slowReaderWindow bytes.
func dialSlowDoQ(t *testing.T, addr netip.AddrPort, m tlsMaterial, source string) *doqClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	udp, err := net.ListenUDP(ipFamily("udp", addr), &net.UDPAddr{IP: net.ParseIP(source)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	conn, err := quic.Dial(ctx, udp, net.UDPAddrFromAddrPort(addr), doqConfig(m), &quic.Config{
		MaxIdleTimeout:             time.Minute,
		InitialStreamReceiveWindow: slowReaderWindow,
		MaxStreamReceiveWindow:     slowReaderWindow,
	})
	if err != nil {
		t.Fatalf("DoQ connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test over") })
	return &doqClient{t: t, conn: conn}
}

func muxHeld(g *gateway, ip string) int { return addrHeld(&g.muxAddrs, ip) }

// A DoQ reply the client has not read yet still counts against the DoH and DoQ in-flight limit: the query keeps its
// place and its address's share until the reply is written. With a share of one query, a second query from the same
// address is answered SERVFAIL while the first reply waits, and once the client has read that reply the place and the
// share are free again.
func TestADoQReplyTheClientHasNotReadYetKeepsItsInFlightPlace(t *testing.T) {
	r, m, addr := newDoQRig(t, rigConfig{perAddr: 1, tcpIdle: time.Hour})
	r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), make([]byte, largeReplyPadding)...) })
	c := dialSlowDoQ(t, addr, m, clientAllowed)

	// Given a reply larger than the client's stream window, of which the client has read only the length.
	first := c.stream()
	sendDoQ(t, first, doqQuery(t, "large.example."))
	_ = first.SetReadDeadline(time.Now().Add(watchdog))
	var size [2]byte
	if _, err := io.ReadFull(first, size[:]); err != nil {
		t.Fatalf("STUCK/ENVIRONMENT: reading the length of the large reply: %v", err)
	}
	if q := r.nextQuery(); q.ip != clientAllowed {
		t.Fatalf("the decider saw the query from %s, want %s", q.ip, clientAllowed)
	}

	// Then the query still holds its place and its address's share.
	if n := r.g.muxInflight.Load(); n != 1 {
		t.Fatalf("%d DoH and DoQ queries counted in flight while a reply of %d bytes waits for the client to read it, want 1",
			n, binary.BigEndian.Uint16(size[:]))
	}
	if n := muxHeld(r.g, clientAllowed); n != 1 {
		t.Fatalf("the client address holds %d of its share of the DoH and DoQ queries while its reply waits, want 1", n)
	}

	// And a second query from the same address is over its share.
	servfailFor(t, c.query(doqQuery(t, "second.example.")))

	// When the client reads the whole reply, the place and the share are given back before the reply's FIN.
	rest, err := readDoQ(t, first)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("the large reply ended with %v, want a FIN after it", err)
	}
	if got := int(binary.BigEndian.Uint16(size[:])); got != len(rest) {
		t.Fatalf("the large reply carried %d bytes after its length of %d", len(rest), got)
	}
	if n := r.g.muxInflight.Load(); n != 0 {
		t.Fatalf("%d DoH and DoQ queries counted in flight after the client read its reply, want 0", n)
	}
	if n := muxHeld(r.g, clientAllowed); n != 0 {
		t.Fatalf("the client address holds %d of its share after reading its reply, want 0", n)
	}
	third := doqQuery(t, "third.example.")
	want := append(echoWithQR(seenQuery{wire: third})[0], make([]byte, largeReplyPadding)...)
	if got := c.query(third); len(got) < 2 || !bytes.Equal(got[2:], want[2:]) {
		t.Fatalf("a query after the reply was read got %d bytes, want the decider's answer of %d", len(got), len(want))
	}
}

// A reply whose write ends without the client reading it, because the client gave up the stream, gives back the
// place and the share too.
func TestADoQReplyTheClientStopsReadingGivesBackItsInFlightPlace(t *testing.T) {
	r, m, addr := newDoQRig(t, rigConfig{perAddr: 1, tcpIdle: time.Hour})
	r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), make([]byte, largeReplyPadding)...) })
	c := dialSlowDoQ(t, addr, m, clientAllowed)

	s := c.stream()
	sendDoQ(t, s, doqQuery(t, "large.example."))
	_ = s.SetReadDeadline(time.Now().Add(watchdog))
	var size [2]byte
	if _, err := io.ReadFull(s, size[:]); err != nil {
		t.Fatalf("STUCK/ENVIRONMENT: reading the length of the large reply: %v", err)
	}
	r.nextQuery()
	if n := r.g.muxInflight.Load(); n != 1 {
		t.Fatalf("%d DoH and DoQ queries counted in flight while the reply waits, want 1", n)
	}

	s.CancelRead(rfcDoQRequestCancelled) // STOP_SENDING: the gateway's write of the rest ends
	eventually(t, "the reply the client stopped reading to give back its place and its address's share", func() bool {
		return r.g.muxInflight.Load() == 0 && muxHeld(r.g, clientAllowed) == 0
	})
}
