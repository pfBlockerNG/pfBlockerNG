package spoa

import (
	"context"
	"net"
	"testing"
	"time"
)

// stopsAtRead is a connection whose server is stopped just as it is about to wait for the peer's frame n: cancel has taken the
// connection's deadline by the time the server sets the one for that frame.
type stopsAtRead struct {
	net.Conn
	n      int
	cancel context.CancelFunc
	ended  chan struct{} // closed once the stop set the deadline
}

func (c *stopsAtRead) SetDeadline(t time.Time) error {
	defer close(c.ended)
	return c.Conn.SetDeadline(t)
}

func (c *stopsAtRead) SetReadDeadline(t time.Time) error {
	if c.n--; c.n == 0 {
		c.cancel()
		<-c.ended
	}
	return c.Conn.SetReadDeadline(t)
}

type stopsAtReadListener struct {
	net.Listener
	n      int
	cancel context.CancelFunc
}

func (l *stopsAtReadListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &stopsAtRead{Conn: c, n: l.n, cancel: l.cancel, ended: make(chan struct{})}, nil
}

// GIVEN a peer that stays connected WHEN the server is stopped between two of its frames, or before its first THEN Serve ends at once:
// whoever stops it (SPOA turned off, Core's end) does not wait for the peer (#5093).
func TestServeEndsThoughAPeerStaysConnected(t *testing.T) {
	for name, n := range map[string]int{"before the hello": 1, "before the next check": 2} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			srv, err := NewServer(ServerConfig{ReadTimeout: time.Hour, Handler: func(context.Context, []Message) ([]Action, bool, error) {
				return nil, false, nil
			}}, &stopsAtReadListener{Listener: ln, n: n, cancel: cancel})
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			go func() { served <- srv.Serve(ctx) }()
			peer, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if n > 1 {
				hello, _ := EncodeKVList([]KV{{Key: "supported-versions", Value: StringValue("2.0")},
					{Key: "max-frame-size", Value: Uint32Value(16384)}, {Key: "capabilities", Value: StringValue("")}})
				if err := WriteFrame(peer, Frame{Type: FrameTypeHaproxyHello, Flags: FrameFlagFin, Payload: hello}); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-served:
				if err != nil {
					t.Errorf("Serve = %v, want nil after a stop", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("STUCK: Serve waits for a peer that stays connected")
			}
		})
	}
}
