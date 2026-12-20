package spoa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// failingListener fails its accepts with fail(n), n counting them from 0, and takes a connection whenever fail gives nil.
type failingListener struct {
	net.Listener
	fail   func(n int) error
	n      int
	failed chan struct{} // closed at the first failure
	once   sync.Once
}

func (l *failingListener) Accept() (net.Conn, error) {
	n := l.n
	l.n++
	if err := l.fail(n); err != nil {
		l.once.Do(func() { close(l.failed) })
		return nil, err
	}
	return l.Listener.Accept()
}

// accept is cause as the kernel's refusal of an accept reaches Serve.
func accept(cause syscall.Errno) error {
	return &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", cause)}
}

// served is a running server on a listener that fails as fail says.
type served struct {
	*Server
	failed chan struct{}
	stop   context.CancelFunc
	ended  chan error
	log    []string // read it once Serve ended
}

func serveFailing(t *testing.T, readTimeout time.Duration, fail func(n int) error) *served {
	t.Helper()
	s := &served{failed: make(chan struct{}), ended: make(chan error, 1)}
	srv, err := NewServer(ServerConfig{ReadTimeout: readTimeout,
		Handler: func(context.Context, []Message) ([]Action, bool, error) { return nil, false, nil },
		Logf:    func(format string, a ...any) { s.log = append(s.log, fmt.Sprintf(format, a...)) },
	}, &failingListener{Listener: listen(t), fail: fail, failed: s.failed})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.Server, s.stop = srv, cancel
	t.Cleanup(cancel)
	go func() { s.ended <- srv.Serve(ctx) }()
	return s
}

func (s *served) end(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.ended:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("STUCK: Serve never ended")
		return nil
	}
}

// greeted is a connection of HAProxy's once the agent answered its hello.
func greeted(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	payload, _ := EncodeKVList([]KV{{Key: "supported-versions", Value: StringValue("2.0")},
		{Key: "max-frame-size", Value: Uint32Value(16384)}, {Key: "capabilities", Value: StringValue("")}})
	if err := WriteFrame(c, Frame{Type: FrameTypeHaproxyHello, Flags: FrameFlagFin, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	if f, err := ReadFrame(c, 16384); err != nil || f.Type != FrameTypeAgentHello {
		t.Fatalf("HAProxy's hello = %+v, %v; want the agent's hello", f, err)
	}
	return c
}

// GIVEN a host short of file descriptors or of socket buffers WHEN accepts fail THEN the listener lives on: once they succeed HAProxy is
// answered, and the log names the cause once, not at every try (#4391).
func TestServeOutlivesTemporaryAcceptErrors(t *testing.T) {
	for _, cause := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM} {
		t.Run(cause.Error(), func(t *testing.T) {
			s := serveFailing(t, 0, func(n int) error {
				if n < 4 {
					return accept(cause)
				}
				return nil
			})
			greeted(t, s.Addr())
			s.stop()
			if err := s.end(t); err != nil {
				t.Errorf("Serve = %v, want nil after a stop", err)
			}
			if len(s.log) != 1 || !strings.Contains(s.log[0], cause.Error()) {
				t.Errorf("logged %q, want one line that names %q", s.log, cause.Error())
			}
		})
	}
}

// GIVEN accepts that keep failing WHEN the server is stopped THEN Serve ends without an error (#4391).
func TestServeEndsAtAStopWhileAcceptsFail(t *testing.T) {
	s := serveFailing(t, 0, func(int) error { return accept(syscall.EMFILE) })
	<-s.failed
	s.stop()
	if err := s.end(t); err != nil {
		t.Errorf("Serve = %v, want nil after a stop", err)
	}
}

// GIVEN a connection HAProxy keeps open WHEN the listener fails for good THEN Serve says so at once, and ends the connection and the
// listener: whoever serves can then listen again (#4391).
func TestServeEndsWhenItsListenerFailsForGood(t *testing.T) {
	broken, fatal := errors.New("the listener is broken"), make(chan struct{})
	s := serveFailing(t, time.Hour, func(n int) error {
		if n == 0 {
			return nil
		}
		<-fatal
		return broken
	})
	greeted(t, s.Addr())
	close(fatal)
	if err := s.end(t); !errors.Is(err, broken) {
		t.Errorf("Serve = %v, want the listener's error", err)
	}
	if err := s.ln.Close(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a close of the listener after Serve = %v, want it closed already", err)
	}
}

// GIVEN a connection of HAProxy's pool WHEN it stays idle past the read timeout THEN the agent closes it normally and counts no error; one
// that stops in the middle of a frame, or between two fragments, is still an error (#4391).
func TestAnIdleConnectionIsClosedNormally(t *testing.T) {
	for _, c := range []struct {
		name   string
		sent   []byte
		status uint32
		errors uint64
	}{
		{"idle", nil, StatusNormal, 0},
		{"in the frame's length", []byte{0, 0}, StatusIOError, 1},
		{"in the frame", []byte{0, 0, 0, 20, FrameTypeNotify}, StatusIOError, 1},
		{"between fragments", []byte{0, 0, 0, 7, FrameTypeNotify, 0, 0, 0, 0, 1, 1}, StatusIOError, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := serveFailing(t, 200*time.Millisecond, func(int) error { return nil })
			conn := greeted(t, s.Addr())
			if _, err := conn.Write(c.sent); err != nil {
				t.Fatal(err)
			}
			f, err := ReadFrame(conn, 16384)
			if err != nil || f.Type != FrameTypeAgentDisconnect {
				t.Fatalf("the agent sent %+v, %v; want its disconnect", f, err)
			}
			kvs, err := DecodeKVList(f.Payload)
			if err != nil || len(kvs) == 0 || kvs[0].Key != "status-code" || kvs[0].Value.Uint != uint64(c.status) {
				t.Errorf("the agent's disconnect = %+v, %v; want status-code %d", kvs, err, c.status)
			}
			if got := s.Metrics().Errors; got != c.errors {
				t.Errorf("%d errors counted, want %d", got, c.errors)
			}
		})
	}
}
