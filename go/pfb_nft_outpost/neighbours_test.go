//go:build linux

package main

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#1621): Core's neighbours request is answered with the kernel's table as read now, so that Core needs no netlink socket of
// its own; a table that cannot be read is an error with the reason, and a request that carries data is refused unread.
func TestTheNeighboursRequestReadsTheTable(t *testing.T) {
	defer func(f func() (map[netip.Addr]link.Neighbour, error)) { readNeighbours = f }(readNeighbours)
	s, _ := newTestServer(t, t.TempDir())
	dial := listening(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	want := map[netip.Addr]link.Neighbour{netip.MustParseAddr("192.0.2.7"): {MAC: "02:00:00:00:00:01", Interface: "igb1"}, netip.MustParseAddr("2001:db8::7"): {MAC: "02:00:00:00:00:01", Interface: "igb1"}}
	readNeighbours = func() (map[netip.Addr]link.Neighbour, error) { return want, nil }
	if got, err := link.AskNeighbours(ctx, dial()); err != nil || !maps.Equal(got, want) {
		t.Errorf("the neighbours = %v, %v; want %v", got, err, want)
	}
	readNeighbours = func() (map[netip.Addr]link.Neighbour, error) { return nil, errors.New("no table") }
	if got, err := link.AskNeighbours(ctx, dial()); err == nil || !strings.Contains(err.Error(), "no table") {
		t.Errorf("a table that cannot be read = %v, %v; want the reason", got, err)
	}
}
