package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// givenUp is a context that is over once its flag is set, with nothing told of it: the moment between a cancel and what it stops.
type givenUp struct {
	context.Context
	over atomic.Bool
}

func (g *givenUp) Err() error {
	if g.over.Load() {
		return context.Canceled
	}
	return nil
}

// Issue #5031: the decider gives a forward up once it answers without it, and the client's connection may be over then, its pool closed. A
// retry whose reply arrives at that moment closes its connection: nothing else would, and the cancel may still spoil it for another query.
func TestARetryWhoseQueryIsOverLeavesNoConnection(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	header, query := headerFor(t, "ipv4 tcp"), buildQuery(t, 0x5031, "late.example.", true)
	ctx, closed := &givenUp{Context: t.Context()}, make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			closed <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, len(header)+2+len(query))); err != nil {
			closed <- err
			return
		}
		ctx.over.Store(true)
		reply := echoWithQR(seenQuery{wire: query})[0]
		_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
		_, err = conn.Read(make([]byte, 1))
		closed <- err
	}()
	if newUpstream(l.Addr().String(), watchdog).newPool(header).exchange(ctx, query) == nil {
		t.Fatal("no reply: the retry did not run")
	}
	if err := <-closed; !errors.Is(err, io.EOF) {
		t.Errorf("the upstream's end of the connection: %v, want it closed", err)
	}
}

// The answer the decider gives without a forward is sent at once, however long the forward takes to end: a DoQ server's client, for one,
// waits for another query's dial without seeing the cancel.
func TestAQueryDoesNotWaitForAForwardTheDeciderGaveUpOn(t *testing.T) {
	asked, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	fwd := func(context.Context, []byte) []byte { close(asked); <-release; return nil }
	decide := func(_ []byte, _ string, fwd func([]byte) []byte, _, _, _ string) []byte {
		go fwd(nil)
		<-asked
		return []byte("answer")
	}
	g := newGateway(nil, decide, nil, time.Minute, t.Logf)
	answered := make(chan []byte, 1)
	go func() {
		answered <- g.resolve(t.Context(), netip.MustParseAddr("192.0.2.1"), netip.Addr{}, clientTCP, nil, fwd)
	}()
	select {
	case got := <-answered:
		if string(got) != "answer" {
			t.Errorf("resolve = %q, want the decider's answer", got)
		}
	case <-time.After(watchdog):
		t.Error("the query waits for its forward")
	}
}
