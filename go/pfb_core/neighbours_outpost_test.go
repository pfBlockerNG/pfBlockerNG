package main

import (
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// Scenario (#1621): a Core with an Outpost at --jobs-socket asks it for the neighbour table. An Outpost that is down is an error, so the
// known addresses stay.
func TestCoreAsksTheOutpostAtItsSocketForTheNeighbours(t *testing.T) {
	path := filepath.Join(scratchDir(t), "jobs.sock")
	process.SetSocket(path)
	defer process.SetSocket("")
	want := map[netip.Addr]link.Neighbour{phoneAddr: {MAC: phoneMAC, Interface: "igb1"}}
	outpost := linktest.Listen(t, path, func(j link.Job, ctrl *net.UnixConn, _ []*os.File) link.Outcome {
		if j.Name != link.Neighbours {
			t.Errorf("Core asked for %q", j.Name)
		}
		_ = link.WriteNeighbours(ctrl, link.NeighboursAnswer{Neighbours: want})
		return link.Outcome{}
	}, nil)
	if got, err := (fileDNS{}).Neighbours(t.Context()); err != nil || !maps.Equal(got, want) {
		t.Errorf("%d neighbours, %v; want the Outpost's, %v", len(got), err, want)
	}
	outpost.Stop()
	if got, err := (fileDNS{}).Neighbours(t.Context()); err == nil {
		t.Errorf("without the Outpost = %d neighbours; want an error", len(got))
	}
}
