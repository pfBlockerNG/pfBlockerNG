package link

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Scenario (#1621): Core asks for the neighbour table and gets each address's MAC address, or the Outpost's refusal.
func TestTheNeighboursRequest(t *testing.T) {
	want := map[netip.Addr]Neighbour{netip.MustParseAddr("192.0.2.7"): {MAC: "02:00:00:00:00:01", Interface: "igb1"}, netip.MustParseAddr("fe80::1"): {MAC: "02:00:00:00:00:02", Interface: "igb1"}}
	for _, a := range []NeighboursAnswer{{Neighbours: want}, {Err: "refused: not here"}} {
		mine, theirs, err := Pair()
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.FileConn(theirs)
		_ = theirs.Close()
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			j, ctrl, _, err := ReadJob(mine)
			if err != nil || j.Name != Neighbours || len(j.Args)+len(j.Env) > 0 {
				t.Errorf("the request = %+v, %v; want a data-free %s", j, err, Neighbours)
				return
			}
			_ = WriteNeighbours(ctrl, a)
			_ = ctrl.Close()
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		got, err := AskNeighbours(ctx, c.(*net.UnixConn))
		cancel()
		_ = c.Close()
		_ = mine.Close()
		if a.Err == "" && (err != nil || !maps.Equal(got, want)) {
			t.Errorf("the neighbours = %v, %v; want %v", got, err, want)
		}
		if a.Err != "" && (err == nil || !strings.Contains(err.Error(), a.Err)) {
			t.Errorf("a refused request = %v, %v; want the refusal", got, err)
		}
	}
}

// Scenario (#1621): an Outpost reads its table for a data-free request alone; any other is refused before a read.
func TestANeighboursRequestWithDataIsRefused(t *testing.T) {
	for _, j := range []Job{{Name: Neighbours, Args: []string{"x"}}, {Name: Neighbours, Env: []string{"A=b"}}} {
		mine, theirs, err := Pair()
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.FileConn(theirs)
		_ = theirs.Close()
		if err != nil {
			t.Fatal(err)
		}
		read := false
		_ = AnswerNeighbours(j, mine, nil, func() (map[netip.Addr]Neighbour, error) { read = true; return nil, nil })
		_ = mine.Close()
		raw, _ := io.ReadAll(c)
		_ = c.Close()
		if read || !strings.Contains(string(raw), "refused: ") {
			t.Errorf("%+v = %q, the table read: %v; want it refused unread", j, raw, read)
		}
	}
}

// Scenario (#1621): an Outpost that stopped reading its link, with the link's queue full, holds a request back no longer than its context.
func TestARequestOnAFullLinkEndsWithItsContext(t *testing.T) {
	mine, theirs, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer mine.Close()
	f, err := net.FileConn(theirs)
	_ = theirs.Close()
	if err != nil {
		t.Fatal(err)
	}
	c := f.(*net.UnixConn)
	defer c.Close()
	for err == nil {
		_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		_, err = c.Write([]byte(jobMark))
	}
	_ = c.SetWriteDeadline(time.Time{})
	for name, request := range map[string]func(context.Context) error{
		Neighbours: func(ctx context.Context) error { _, err := AskNeighbours(ctx, c); return err },
		Listeners:  func(ctx context.Context) error { _, _, err := Ask(ctx, c, Listeners); return err },
		Tables:     func(ctx context.Context) error { _, err := AskTables(ctx, c, nil, nil); return err },
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- request(ctx) }()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("the %s request = %v, want %v", name, err, context.DeadlineExceeded)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("STUCK: the %s request still waits 10s after its context ended", name)
		}
	}
}
