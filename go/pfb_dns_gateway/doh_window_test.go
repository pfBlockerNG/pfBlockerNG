package main

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// Over HTTP/2 the server holds whatever DATA its flow-control windows let a client send before the handler reads it. The
// windows it grants are those of one DNS message, per request and per connection, so what an allowed client parks in
// unread request bodies stays as small as one POST, not the megabyte of Go's defaults.
func TestDoHOverHTTP2GrantsAWindowOfOneDNSMessage(t *testing.T) {
	_, m, addr := newDoHRig(t)
	raw, err := (&net.Dialer{Timeout: watchdog, LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientAllowed)}}).Dial("tcp4", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	c := tls.Client(raw, m.clientConfig("h2"))
	_ = c.SetDeadline(time.Now().Add(watchdog))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("negotiated %q, want h2", p)
	}
	if _, err := c.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := writeH2Frame(c, 0x4, 0, 0, nil); err != nil { // SETTINGS
		t.Fatal(err)
	}
	if err := writeH2Frame(c, 0x6, 0, 0, []byte{'w', 'i', 'n', 'd', 'o', 'w', 0, 0}); err != nil { // PING
		t.Fatal(err)
	}

	// What the server grants before it answers the PING: its settings and its connection window updates.
	// RFC 9113 6.9.2: both windows start at 65535.
	stream, conn := uint32(65535), uint32(65535)
	for {
		typ, flags, sid, payload, err := readH2Frame(c)
		if err != nil {
			t.Fatal(err)
		}
		switch typ {
		case 0x4: // SETTINGS
			if flags&0x1 == 0 {
				for i := 0; i+6 <= len(payload); i += 6 {
					if binary.BigEndian.Uint16(payload[i:]) == 0x4 { // SETTINGS_INITIAL_WINDOW_SIZE
						stream = binary.BigEndian.Uint32(payload[i+2:])
					}
				}
			}
		case 0x8: // WINDOW_UPDATE
			if sid == 0 && len(payload) >= 4 {
				conn += binary.BigEndian.Uint32(payload) & 0x7fffffff
			}
		case 0x6: // PING
			if flags&0x1 != 0 {
				if stream > maxWire || conn > maxWire {
					t.Fatalf("the server grants %d bytes per request and %d per connection, want at most %d each", stream, conn, maxWire)
				}
				return
			}
		}
	}
}

// writeH2Frame writes one HTTP/2 frame: its 9-byte header, then payload.
func writeH2Frame(w io.Writer, typ, flags byte, stream uint32, payload []byte) error {
	var head [9]byte
	head[0] = byte(len(payload) >> 16)
	head[1] = byte(len(payload) >> 8)
	head[2] = byte(len(payload))
	head[3] = typ
	head[4] = flags
	binary.BigEndian.PutUint32(head[5:], stream&0x7fffffff)
	if _, err := w.Write(head[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// readH2Frame reads one HTTP/2 frame and returns its type, flags, stream identifier and payload.
func readH2Frame(r io.Reader) (typ, flags byte, stream uint32, payload []byte, err error) {
	var head [9]byte
	if _, err = io.ReadFull(r, head[:]); err != nil {
		return 0, 0, 0, nil, err
	}
	n := int(head[0])<<16 | int(head[1])<<8 | int(head[2])
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, 0, 0, nil, err
	}
	return head[3], head[4], binary.BigEndian.Uint32(head[5:]) & 0x7fffffff, payload, nil
}
