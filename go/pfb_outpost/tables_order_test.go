package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// A flush Core sends after it stopped the bouncer runs after the load the bouncer sent first, even while that load is
// still in pfctl: the table ends empty, never refilled behind the flush.
func TestAFlushSentDuringALoadRunsAfterIt(t *testing.T) {
	p, f := newFakeTables(t)
	loading, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseLoad := func() { once.Do(func() { close(release) }) }
	p.run = func(ctx context.Context, args ...string) ([]byte, error) {
		if slices.Contains(args, "replace") {
			close(loading)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return f.run(ctx, args...)
	}
	old := pf
	pf = p
	t.Cleanup(func() { pf = old })
	c := serving(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	var asks sync.WaitGroup
	t.Cleanup(func() { releaseLoad(); cancel(); asks.Wait() }) // runs first: no request outlives the test, even a failed one
	replaced, flushed := make(chan error, 1), make(chan error, 1)
	asks.Go(func() {
		_, err := link.AskTables(ctx, c, []string{"replace", "v4"}, []byte("192.0.2.1\n"))
		replaced <- err
	})
	<-loading
	ctrl, err := link.Start(c, link.Job{Name: link.Tables, Args: []string{"flush", "v4"}}, nil) // sent now, behind the load
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })
	asks.Go(func() {
		var size [4]byte
		_, err := io.ReadFull(ctrl, size[:])
		body := make([]byte, binary.BigEndian.Uint32(size[:]))
		if err == nil {
			_, err = io.ReadFull(ctrl, body)
		}
		var a link.TablesAnswer
		if err == nil {
			err = json.Unmarshal(body, &a)
		}
		if err == nil && a.Err != "" {
			err = errors.New(a.Err)
		}
		flushed <- err
	})
	// a job no Outpost knows, answered at once: once it is, the flush sent before it on c has been read and queued
	probe, err := link.Start(c, link.Job{Name: "nosuchjob"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var o link.Outcome
	if err := json.NewDecoder(probe).Decode(&o); err != nil || o.Exit != 126 {
		t.Fatalf("the probe job = %+v, %v; want it refused", o, err)
	}
	_ = probe.Close()
	select {
	case err := <-flushed:
		t.Fatalf("flush answered (%v) while the load before it was still in pfctl", err)
	default:
	}
	releaseLoad()
	if err := <-replaced; err != nil {
		t.Fatalf("replace = %v", err)
	}
	if err := <-flushed; err != nil {
		t.Fatalf("flush = %v", err)
	}
	assertTable(t, f, "crowdsec_v4")
}
