package spoa

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

type panicConn struct{ net.Conn }

func (panicConn) Read([]byte) (int, error) { panic("boom") }

type panicListener struct {
	net.Listener
	conns int
}

func (l *panicListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if l.conns++; err == nil && l.conns == 1 {
		return panicConn{c}, nil
	}
	return c, err
}

// Scenario (#4986): a connection that panics is closed, and the server answers the next one.
func TestAConnectionThatPanicsIsClosedAlone(t *testing.T) {
	logged := make(chan string, 8)
	srv, err := NewServer(ServerConfig{Logf: func(format string, args ...any) { logged <- format },
		Handler: func(context.Context, []Message) ([]Action, bool, error) { return nil, false, nil }}, &panicListener{Listener: listen(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", srv.Addr(), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		return c
	}
	if _, err := dial().Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("the connection that panicked reads %v, want it closed", err)
	}
	<-logged
	hello, err := EncodeKVList([]KV{{Key: "supported-versions", Value: StringValue("2.0")}, {Key: "max-frame-size", Value: Uint32Value(16384)}, {Key: "capabilities", Value: StringValue("pipelining")}})
	if err != nil {
		t.Fatal(err)
	}
	c := dial()
	if err := WriteFrame(c, Frame{Type: FrameTypeHaproxyHello, Flags: FrameFlagFin, Payload: hello}); err != nil {
		t.Fatal(err)
	}
	if f, err := ReadFrame(c, 16384); err != nil || f.Type != FrameTypeAgentHello {
		t.Errorf("the next connection gets %v, %v; want the agent's hello", f.Type, err)
	}
}

// Scenario (#4986): a handler that panics is an error that names the place.
func TestAHandlerThatPanicsNamesItsPlace(t *testing.T) {
	s := &Server{cfg: ServerConfig{Handler: func(context.Context, []Message) ([]Action, bool, error) { panic("boom") }}}
	if _, _, err := s.safeHandle(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "panic_test.go") {
		t.Errorf("safeHandle = %v, want the panic's place", err)
	}
}
