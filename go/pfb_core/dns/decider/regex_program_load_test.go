package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Core's load measures a stored rule before it compiles it: a nested repeat in a snapshot is dropped without being expanded.
func TestCoresLoadMeasuresARuleBeforeItCompilesIt(t *testing.T) {
	s := newSnapshot()
	s.regexDB.set("Rx#0", &regexEntry{re: regexp.MustCompile("(?is)(?:" + strings.Repeat("a", 300) + "){1000}"),
		band: PRIO_FEED_BLOCK, groupOwner: "DNSBL_R", groupOrigin: "custom"})
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, s); err != nil {
		t.Fatal(err)
	}
	s = nil
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	loaded, err := loadSnapshotFile(path)
	runtime.ReadMemStats(&after)
	if err != nil || loaded.regexDB.len() != 0 {
		t.Fatalf("loadSnapshotFile = %v; want the snapshot loaded without the nested repeat", err)
	}
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 16<<20 {
		t.Errorf("the load allocated %d MiB to drop one rule; want at most 16 MiB", spent>>20)
	}
}

// The gate charges what the build serves: a long literal over the program cap is dropped by the build and costs the gate
// nothing, and a long alternation within the caps is measured, not refused for its length.
func TestTheRAMGateChargesLongRowsWhatTheBuildServes(t *testing.T) {
	words := make([]string, 120)
	for i := range words {
		words[i] = fmt.Sprintf("w%03dq", i)
	}
	for name, row := range map[string]string{
		"a 6,002-byte literal over the cap":      "/" + strings.Repeat("a", 6002) + "/",
		"a 734-byte alternation within the caps": `/^(?:` + strings.Join(words, "|") + `)\.example$/`,
	} {
		if err := writeWithRAM(t, regexGateSet(row), regexGateRAM); err != nil {
			t.Errorf("WriteSnapshot of %s on %d MiB = %v; want it built", name, regexGateRAM>>20, err)
		}
	}
}

// The gate charges a served rule its program's bound: a box one byte short of two copies of it declines.
func TestTheRAMGateChargesAServedRuleItsBound(t *testing.T) {
	inner := `^xn--[\pL\pN-]+\.(?:[\pL]{2,})$`
	p := regexrules.RetainedBytes(inner, false)
	if p == 0 {
		t.Fatal("the IDN rule is not served")
	}
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "Rx", Group: "DNSBL_R", LogFlag: "1", Rows: []string{"/" + inner + "/"}}}}
	fits := RELOAD_RAM_HEADROOM_BYTES + 2*(RELOAD_BYTES_PER_ENTRY+p)
	dns, policy := coretest.Settings()
	if err := writeSettingsWithRAM(t, set, dns, policy, fits); err != nil {
		t.Errorf("WriteSnapshot at the exact fit = %v; want it built", err)
	}
	if err := writeSettingsWithRAM(t, set, dns, policy, fits-1); !isRAMRefusal(err) {
		t.Errorf("WriteSnapshot one byte under = %v; want the refusal", err)
	}
}
