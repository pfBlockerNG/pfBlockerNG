package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// legalRule is a legal rule just under a tenth of the instruction cap.
const legalRule = `(?:\w?){449}!`

// Core's load of a snapshot holds it to the build's caps: a rule over a cap is dropped and logged by name, and the rest of
// the snapshot loads, every legal rule of it.
func TestCoresLoadDropsTheRulesOutOfBoundsAndLoadsTheRest(t *testing.T) {
	out := bldCaptureLog(t)
	rows := 60
	s := newSnapshot()
	s.regexDB.set("Rx#0", &regexEntry{re: regexp.MustCompile(`(?is)^ads?[0-9]*\.`), band: PRIO_FEED_BLOCK,
		groupOwner: "DNSBL_R", groupOrigin: "custom"})
	s.regexDB.set("Rx#1", &regexEntry{re: regexp.MustCompile(`(?is)(?:\w?){1000}(?:\w?){1000}(?:\w?){600}!`), band: PRIO_FEED_BLOCK,
		groupOwner: "DNSBL_R", groupOrigin: "custom"})
	for i := range rows {
		s.userRegexDB.set(fmt.Sprintf("u%d", i), &regexEntry{re: regexp.MustCompile("(?is)" + legalRule),
			band: PRIO_USER_BLOCK, groupOwner: "DNSBL_Regex", groupOrigin: "builtin"})
	}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatalf("loadSnapshotFile = %v; want the snapshot loaded without the rules out of bounds", err)
	}
	if loaded.regexDB.len() != 1 || loaded.userRegexDB.len() != rows {
		t.Errorf("loaded %d feed and %d user rules; want 1 (the other is over the cap) and all %d", loaded.regexDB.len(),
			loaded.userRegexDB.len(), rows)
	}
	if log := out.String(); !strings.Contains(log, "Rx#1") || !strings.Contains(log, "over the 5000-instruction cap") {
		t.Errorf("log = %q; want the over-cap rule named with its cap", log)
	}
}

// A short anchored class rule that RE2 makes one-pass keeps a copy of its ranges per instruction: `^\pL{990}$` is 10
// characters and keeps about 9 MB. Twenty such rows on a box with 8 MiB above the headroom are never built into Core: the
// gate declines them, or they are not served.
func TestTwentyOnePassClassRulesAreNotBuilt(t *testing.T) {
	rows := make([]string, 20)
	for i := range rows {
		rows[i] = fmt.Sprintf(`/^\pL{%d}$/`, 971+i)
	}
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	snapshotTotalRAM = func() (uint64, bool) { return regexGateRAM, true }
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	_, err := WriteSnapshot(path, regexGateSet(rows...), dns, policy)
	if err != nil {
		if !strings.Contains(err.Error(), "RAM-constrained") {
			t.Fatalf("WriteSnapshot = %v", err)
		}
		return
	}
	if loaded, err := loadSnapshotFile(path); err != nil || loaded.regexDB.len() != 0 {
		t.Errorf("WriteSnapshot built the one-pass rules on %d MiB (load: %v); want them declined or not served", regexGateRAM>>20, err)
	}
}
