package main

import (
	"context"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// Issue #6327: the quarter hour reads the settings again to see the platform's scheduled-work off switch. While the switch stays on,
// it must change nothing: what watches the store (pfB-DNS, SPOA) follows every change the store takes in.
//
// GIVEN Core holds scheduled work switched off, and the configuration was changed behind its back
// WHEN the quarter hour's two readers, the scheduler's off check and the maintenance gate, read it
// THEN the store keeps its settings and tells no one, and the notice of a save still takes the change in.
func TestTheQuarterHourTakesNothingInWhileScheduledWorkStaysSwitchedOff(t *testing.T) {
	b := &offBackend{scheduledOff: true}
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	told := 0
	st.Watch(func() { told++ })
	b.set(true, true)
	readers := map[string]func(){
		"the off check": func() {
			if off, pending := packageOff(t.TempDir(), st)(); !off || pending {
				t.Errorf("packageOff = off=%t pending=%t, want off=true pending=false", off, pending)
			}
		},
		"the maintenance gate": func() {
			gate := gateMaintenance(func(context.Context) error { t.Error("maintenance ran"); return nil }, newLaneSettings(st, t.Logf), t.Logf)
			if err := gate(t.Context()); err != nil {
				t.Error(err)
			}
		},
	}
	packageDisabled := func() any {
		snap, err := st.Get([]string{"ingest"})
		if err != nil {
			t.Fatal(err)
		}
		return snap.Projections[0].Value["packageDisabled"]
	}
	for name, read := range readers {
		read()
		if told != 0 || packageDisabled() != false {
			t.Errorf("%s took the change in: watchers told %d times, packageDisabled %v; want 0 and false", name, told, packageDisabled())
		}
	}

	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if told != 1 || packageDisabled() != true {
		t.Errorf("after a notice: watchers told %d times, packageDisabled %v; want 1 and true", told, packageDisabled())
	}
}

// GIVEN Core holds scheduled work switched off
// WHEN the switch is removed and nothing tells Core
// THEN the next quarter hour sees it, and takes the settings in.
func TestTheQuarterHourSeesTheOffSwitchRemoved(t *testing.T) {
	b := &offBackend{scheduledOff: true}
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.scheduledOff = false
	b.mu.Unlock()
	b.set(true, true)
	if off, pending := packageOff(t.TempDir(), st)(); !off || !pending {
		t.Errorf("packageOff = off=%t pending=%t after the switch was removed, want the package off with its apply pending", off, pending)
	}
}

// GIVEN Core holds scheduled work switched on
// WHEN the switch is set, the configuration is changed too, and nothing tells Core
// THEN the next quarter hour sees the switch and nothing else, for each of its readers.
func TestTheQuarterHourTakesInOnlyTheOffSwitchThatWasSet(t *testing.T) {
	b := &offBackend{}
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.scheduledOff = true
	b.mu.Unlock()
	b.set(true, true)
	if off, pending := packageOff(t.TempDir(), st)(); !off || pending {
		t.Errorf("packageOff = off=%t pending=%t, want off=true pending=false", off, pending)
	}
	snap, err := st.Get([]string{"ingest", "maintenance"})
	if err != nil {
		t.Fatal(err)
	}
	ingest, maintenance := snap.Projections[0].Value, snap.Projections[1].Value
	if ingest["scheduledWorkDisabled"] != true || maintenance["scheduledWorkDisabled"] != true {
		t.Errorf("scheduledWorkDisabled: ingest %v, maintenance %v; want both true", ingest["scheduledWorkDisabled"], maintenance["scheduledWorkDisabled"])
	}
	if ingest["packageDisabled"] != false {
		t.Errorf("packageDisabled = %v: the quarter hour took more in than the switch", ingest["packageDisabled"])
	}
}
