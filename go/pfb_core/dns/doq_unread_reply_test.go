package dns

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// A DoQ reply the client has not read yet holds no slot of the DoH and DoQ query budget, as a DoH reply holds none: the
// client's stream window is far smaller than the reply, so the gateway's write of it waits for the client.
func TestADoQReplyTheClientHasNotReadYetHoldsNoSlot(t *testing.T) {
	const window, padding = 1024, 16 << 10
	r, m, addr := newDoQRig(t, rigConfig{tcpIdle: time.Hour})
	r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), make([]byte, padding)...) })
	conn, err := tryDialDoQWith(t, addr, doqConfig(m), clientAllowed, &quic.Config{
		MaxIdleTimeout:             time.Minute,
		InitialStreamReceiveWindow: window,
		MaxStreamReceiveWindow:     window,
	})
	if err != nil {
		t.Fatalf("DoQ connect: %v", err)
	}
	c := &doqClient{t: t, conn: conn}

	// Given a reply of which the client has read only the length.
	s := c.stream()
	sendDoQ(t, s, doqQuery(t, "large.example."))
	_ = s.SetReadDeadline(time.Now().Add(watchdog))
	var size [2]byte
	if _, err := io.ReadFull(s, size[:]); err != nil {
		t.Fatalf("STUCK/ENVIRONMENT: reading the length of the large reply: %v", err)
	}
	if q := r.nextQuery(); q.ip != clientAllowed {
		t.Fatalf("the decider saw the query from %s, want %s", q.ip, clientAllowed)
	}

	// Then the query holds no slot while its reply waits.
	if n := r.g.muxQueries.inFlight(); n != 0 {
		t.Fatalf("%d DoH and DoQ queries hold a slot while a reply waits for the client to read it, want 0", n)
	}

	// And the client still gets the whole reply, and its FIN, once it reads it.
	rest, err := readDoQ(t, s)
	if got := int(binary.BigEndian.Uint16(size[:])); !errors.Is(err, io.EOF) || got != len(rest) || got <= padding {
		t.Fatalf("the reply carried %d bytes after its length of %d and ended with %v, want more than %d and a FIN",
			len(rest), got, err, padding)
	}
}
