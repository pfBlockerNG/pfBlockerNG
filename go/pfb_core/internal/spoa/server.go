package spoa

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
)

const (
	defaultReadTimeout  = 30 * time.Second
	defaultWriteTimeout = 10 * time.Second
	maxConnsDefault     = 256

	maxAcceptBackoff = time.Second // as net/http's
	acceptLogEvery   = time.Minute // failing accepts are logged no more often
)

// errIdle is a read deadline that passed while the peer sent nothing.
var errIdle = errors.New("spoa: the connection is idle")

// Handler evaluates one NOTIFY frame's messages and returns ACK actions plus whether the request was blocked.
type Handler func(ctx context.Context, msgs []Message) (actions []Action, blocked bool, err error)

// ServerConfig configures a SPOP v2.0 server.
type ServerConfig struct {
	MaxFrameSize uint32 // default DefaultMaxFrame
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	MaxConns     int
	Logf         func(format string, args ...any)
	Handler      Handler
}

// Metrics is a snapshot of the SPOP server's runtime counters.
type Metrics struct {
	Lookups     uint64
	Blocked     uint64
	Errors      uint64
	ActiveConns int64
}

// Server serves HAProxy SPOP v2.0 connections, over the listener it is given.
type Server struct {
	cfg ServerConfig
	ln  net.Listener

	lookups     atomic.Uint64
	blocked     atomic.Uint64
	errors      atomic.Uint64
	activeConns atomic.Int64

	wg sync.WaitGroup
}

// NewServer serves cfg on ln, a listener the Outpost (#4303) or Core itself (#5093) bound: Serve accepts on it until its context ends.
func NewServer(cfg ServerConfig, ln net.Listener) (*Server, error) {
	if cfg.Handler == nil {
		return nil, errors.New("spoa: handler is required")
	}
	if cfg.MaxFrameSize == 0 {
		cfg.MaxFrameSize = DefaultMaxFrame
	}
	if cfg.MaxFrameSize < MinMaxFrameSize || cfg.MaxFrameSize > HardMaxFrameCap {
		return nil, fmt.Errorf("spoa: max frame size %d out of range [%d, %d]", cfg.MaxFrameSize, MinMaxFrameSize, HardMaxFrameCap)
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = defaultReadTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = defaultWriteTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = maxConnsDefault
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Server{cfg: cfg, ln: ln}, nil
}

// Addr returns the bound listener address (useful when binding port 0 in tests).
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Metrics returns a point-in-time snapshot of server counters.
func (s *Server) Metrics() Metrics {
	return Metrics{
		Lookups:     s.lookups.Load(),
		Blocked:     s.blocked.Load(),
		Errors:      s.errors.Load(),
		ActiveConns: s.activeConns.Load(),
	}
}

// Serve accepts connections until ctx is cancelled, which is no error, or the listener fails for good; an accept the host is short of
// descriptors or memory for is tried again. The listener and its connections are closed once it returns.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		<-ctx.Done()
		_ = s.ln.Close()
	}()
	defer func() {
		cancel()
		_ = s.ln.Close() // here too: a Unix socket's path must be gone before the caller makes the next one
		s.wg.Wait()
	}()
	var backoff time.Duration
	var logged time.Time
	sem := make(chan struct{}, s.cfg.MaxConns)
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !temporary(err) {
				return err
			}
			if time.Since(logged) >= acceptLogEvery {
				logged = time.Now()
				s.cfg.Logf("spoa: cannot accept a connection, trying again: %v", err)
			}
			backoff = min(max(2*backoff, 5*time.Millisecond), maxAcceptBackoff)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		select {
		case sem <- struct{}{}:
		default:
			s.errors.Add(1)
			_ = conn.Close()
			continue
		}
		s.activeConns.Add(1)
		s.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				_ = c.Close()
				<-sem
				s.activeConns.Add(-1)
				s.wg.Done()
			}()
			contain.Do(s.cfg.Logf, "a SPOA connection", func() { s.handleConn(ctx, c) })
		}(conn)
	}
}

// temporary is an accept error that passes: the host or Core is short of file descriptors, socket buffers or memory.
func temporary(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM)
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-connCtx.Done()
		_ = conn.SetDeadline(time.Now())
	}()
	awaitFrame := func() { // a stop's deadline stays: whoever stops the server waits for this connection to end (#5093)
		_ = conn.SetReadDeadline(time.Now().Add(s.cfg.ReadTimeout))
		if connCtx.Err() != nil {
			_ = conn.SetReadDeadline(time.Now())
		}
	}

	// 1. Expect HAPROXY-HELLO.
	awaitFrame()
	hello, err := ReadFrame(conn, s.cfg.MaxFrameSize)
	if err != nil {
		if !errors.Is(err, io.EOF) && connCtx.Err() == nil {
			s.errors.Add(1)
		}
		return
	}
	if hello.Type != FrameTypeHaproxyHello {
		s.errors.Add(1)
		s.sendDisconnect(conn, StatusInvalidFrame, "expected HAPROXY-HELLO")
		return
	}
	kvs, err := DecodeKVList(hello.Payload)
	if err != nil {
		s.errors.Add(1)
		s.sendDisconnect(conn, StatusInvalidFrame, "malformed HAPROXY-HELLO")
		return
	}
	var (
		versions    string
		hasVer      bool
		clientMax   uint32
		hasMax      bool
		clientCaps  string
		hasCaps     bool
		healthcheck bool
	)
	for _, kv := range kvs {
		switch kv.Key {
		case "supported-versions":
			if v, ok := kv.Value.AsString(); ok {
				versions, hasVer = v, true
			}
		case "max-frame-size":
			if kv.Value.Type == DataTypeUint32 || kv.Value.Type == DataTypeUint64 {
				clientMax, hasMax = uint32(kv.Value.Uint), true
			}
		case "capabilities":
			if v, ok := kv.Value.AsString(); ok {
				clientCaps, hasCaps = v, true
			}
		case "healthcheck":
			if kv.Value.Type == DataTypeBool {
				healthcheck = kv.Value.Bool
			}
		}
	}
	if !hasVer {
		s.sendDisconnect(conn, StatusNoVersion, "missing supported-versions")
		return
	}
	if !supportsVersion(versions, ProtocolVersion) {
		s.sendDisconnect(conn, StatusUnsupportedVer, "unsupported SPOP version")
		return
	}
	if !hasMax {
		s.sendDisconnect(conn, StatusNoMaxFrameSize, "missing max-frame-size")
		return
	}
	if clientMax < MinMaxFrameSize {
		s.sendDisconnect(conn, StatusMaxFrameTooSmall, "max-frame-size too small")
		return
	}
	if !hasCaps {
		s.sendDisconnect(conn, StatusNoCapabilities, "missing capabilities")
		return
	}
	negMax := min(clientMax, s.cfg.MaxFrameSize)
	negCaps := negotiateCapabilities(clientCaps, []string{"pipelining", "fragmentation"})

	respPayload, err := EncodeKVList([]KV{
		{Key: "version", Value: StringValue(ProtocolVersion)},
		{Key: "max-frame-size", Value: Uint32Value(negMax)},
		{Key: "capabilities", Value: StringValue(negCaps)},
	})
	if err != nil {
		s.errors.Add(1)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
	if err := WriteFrame(conn, Frame{
		Type:    FrameTypeAgentHello,
		Flags:   FrameFlagFin,
		Payload: respPayload,
	}); err != nil {
		s.errors.Add(1)
		return
	}
	if healthcheck {
		return
	}

	// 2. Main NOTIFY / HAPROXY-DISCONNECT loop with fragmentation reassembly.
	var fragBuf []byte
	var fragStream, fragFrame uint64
	inFrag := false

	for {
		awaitFrame()
		f, err := ReadFrame(conn, negMax)
		if err != nil {
			if connCtx.Err() != nil {
				s.sendDisconnect(conn, StatusNormal, "shutting down")
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, errIdle) && !inFrag { // HAProxy's pool keeps idle connections; its idle timeout is as long as ReadTimeout
				s.sendDisconnect(conn, StatusNormal, "idle")
				return
			}
			s.errors.Add(1)
			if errors.Is(err, ErrFrameTooLarge) {
				s.sendDisconnect(conn, StatusFrameTooBig, "frame too large")
			} else {
				s.sendDisconnect(conn, StatusIOError, "read error")
			}
			return
		}

		switch f.Type {
		case FrameTypeHaproxyDisconn:
			s.sendDisconnect(conn, StatusNormal, "normal")
			return

		case FrameTypeNotify:
			if inFrag {
				s.errors.Add(1)
				s.sendDisconnect(conn, StatusBadFragmentation, "unexpected NOTIFY during fragmentation")
				return
			}
			if f.Flags&FrameFlagFin == 0 {
				inFrag = true
				fragStream, fragFrame = f.StreamID, f.FrameID
				fragBuf = append(fragBuf[:0], f.Payload...)
				continue
			}
			if !s.dispatchNotify(connCtx, conn, f.StreamID, f.FrameID, f.Payload, negMax) {
				return
			}

		case FrameTypeUnset:
			if !inFrag || f.StreamID != fragStream || f.FrameID != fragFrame {
				s.errors.Add(1)
				s.sendDisconnect(conn, StatusBadFragmentation, "unexpected fragment")
				return
			}
			if f.Flags&FrameFlagAbort != 0 {
				inFrag = false
				fragBuf = fragBuf[:0]
				continue
			}
			if len(fragBuf)+len(f.Payload) > HardMaxFrameCap {
				s.errors.Add(1)
				s.sendDisconnect(conn, StatusFrameTooBig, "reassembled frame too large")
				return
			}
			fragBuf = append(fragBuf, f.Payload...)
			if f.Flags&FrameFlagFin != 0 {
				inFrag = false
				payload := fragBuf
				fragBuf = nil
				if !s.dispatchNotify(connCtx, conn, fragStream, fragFrame, payload, negMax) {
					return
				}
			}

		default:
			s.errors.Add(1)
			s.sendDisconnect(conn, StatusInvalidFrame, fmt.Sprintf("unexpected frame type %d", f.Type))
			return
		}
	}
}

func (s *Server) dispatchNotify(ctx context.Context, conn net.Conn, streamID, frameID uint64, payload []byte, maxFrame uint32) bool {
	msgs, err := DecodeMessages(payload)
	if err != nil {
		s.errors.Add(1)
		s.sendDisconnect(conn, StatusInvalidFrame, "malformed NOTIFY payload")
		return false
	}
	s.lookups.Add(1)
	actions, blocked, err := s.safeHandle(ctx, msgs)
	if err != nil {
		s.errors.Add(1)
		s.cfg.Logf("spoa handler error: %v", err)
		actions = nil
	} else if blocked {
		s.blocked.Add(1)
	}
	ackPayload, err := EncodeActions(actions)
	if err != nil || uint32(len(ackPayload)+32) > maxFrame {
		s.errors.Add(1)
		ackPayload = nil
	}
	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
	if err := WriteFrame(conn, Frame{
		Type:     FrameTypeAck,
		Flags:    FrameFlagFin,
		StreamID: streamID,
		FrameID:  frameID,
		Payload:  ackPayload,
	}); err != nil {
		s.errors.Add(1)
		return false
	}
	return true
}

func (s *Server) safeHandle(ctx context.Context, msgs []Message) (actions []Action, blocked bool, err error) {
	err = contain.Err(func() (err error) {
		actions, blocked, err = s.cfg.Handler(ctx, msgs)
		return err
	})
	return actions, blocked, err
}

func (s *Server) sendDisconnect(conn net.Conn, code uint32, msg string) {
	payload, err := EncodeKVList([]KV{
		{Key: "status-code", Value: Uint32Value(code)},
		{Key: "message", Value: StringValue(msg)},
	})
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
	_ = WriteFrame(conn, Frame{
		Type:    FrameTypeAgentDisconnect,
		Flags:   FrameFlagFin,
		Payload: payload,
	})
}
