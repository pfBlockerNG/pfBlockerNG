package decider

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #6032: CheckRAM refuses what WriteSnapshot refuses, to the byte, Baseline and a policy's layer together, and writes nothing.
func TestCheckRAMRefusesWhatWriteSnapshotRefuses(t *testing.T) {
	rows := make([]string, 1000)
	for i := range rows {
		rows[i] = fmt.Sprintf("d%04d.example", i)
	}
	dns, policy := coretest.Settings()
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "Ads", Group: "DNSBL_A", LogFlag: "1", Rows: rows}}}
	policies := Policies{Layers: []Layer{layerOf("p.one", rows, nil)}}
	needs := uint64(RELOAD_RAM_HEADROOM_BYTES + 2*2*len(rows)*RELOAD_BYTES_PER_ENTRY)
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	for _, c := range []struct {
		ram     uint64
		refused bool
	}{{needs, false}, {needs - 2, true}} {
		snapshotTotalRAM = func() (uint64, bool) { return c.ram, true }
		path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
		if err := CheckRAM(set, dns, policy, policies); errors.Is(err, ErrRAM) != c.refused || err != nil != c.refused {
			t.Errorf("CheckRAM with %d bytes = %v, want refused %t", c.ram, err, c.refused)
		}
		if _, err := os.Stat(path); err == nil {
			t.Error("CheckRAM wrote a file")
		}
		if _, err := WriteSnapshot(path, set, dns, policy, policies); errors.Is(err, ErrRAM) != c.refused || err != nil != c.refused {
			t.Errorf("WriteSnapshot with %d bytes = %v, want refused %t", c.ram, err, c.refused)
		}
	}
	snapshotTotalRAM = func() (uint64, bool) { return 0, false }
	if err := CheckRAM(set, dns, policy); err == nil || errors.Is(err, ErrRAM) {
		t.Errorf("CheckRAM without a figure = %v, want an error other than ErrRAM", err)
	}
}

// ChargedBytes charges a feed's regex rules where it blocks, and none where it permits: a permit feed serves none of them.
func TestChargedBytesIsWhatTheGateChargesForAFeed(t *testing.T) {
	const pattern = `\pL\pL`
	feed := dnsbl.Feed{Name: "Ads", Group: "DNSBL_A", LogFlag: "1", Rows: []string{"/" + pattern + "/", "ads.example"}}
	want := uint64(2*RELOAD_BYTES_PER_ENTRY) + uint64(regexrules.RetainedBytes(pattern, false))
	if got := ChargedBytes([]dnsbl.Feed{feed}, false); got != want {
		t.Errorf("a feed that blocks is charged %d, want %d", got, want)
	}
	feed.Mode = "permit"
	if got := ChargedBytes([]dnsbl.Feed{feed}, false); got != 2*RELOAD_BYTES_PER_ENTRY {
		t.Errorf("a feed that permits is charged %d, want %d", got, 2*RELOAD_BYTES_PER_ENTRY)
	}
}
