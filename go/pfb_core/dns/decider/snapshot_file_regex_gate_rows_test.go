package decider

import (
	"fmt"
	"math"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// writeSettingsWithRAM is WriteSnapshot of set with the dns and policy settings, on a box of ram bytes.
func writeSettingsWithRAM(t *testing.T, set dnsbl.Set, dns, policy map[string]any, ram uint64) error {
	t.Helper()
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	snapshotTotalRAM = func() (uint64, bool) { return ram, true }
	_, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), set, dns, policy)
	return err
}

func isRAMRefusal(err error) bool {
	return err != nil && strings.Contains(err.Error(), "RAM-constrained")
}

// sourceSet is regexGateSet with a Custom Source of the patterns.
func sourceSet(patterns ...string) dnsbl.Set {
	set := regexGateSet()
	for i := range patterns {
		patterns[i] = fmt.Sprintf("%06d %s", i+1, patterns[i])
	}
	set.Feeds = append(set.Feeds, contentOf("regex", "", "1", patterns...))
	return set
}

// A Custom Source of regular expressions is compiled into the snapshot too, so its rows are charged like a feed's.
func TestTheRAMGateChargesACustomSourceOfRegularExpressions(t *testing.T) {
	if err := writeWithRAM(t, sourceSet(heavyRegexRows("", "")...), regexGateRAM); !isRAMRefusal(err) {
		t.Errorf("WriteSnapshot with a source of heavy patterns on %d MiB = %v; want the RAM gate's refusal", regexGateRAM>>20, err)
	}
}

// Two feeds of one name share one body, but the build compiles its regex rows once for each feed: on a box with room for
// one copy of the program and not two, the gate declines.
func TestTheRAMGateChargesASharedBodysRegexForEachFeed(t *testing.T) {
	inner := strings.Repeat(`\pL`, 4)
	program := uint64(regexrules.RetainedBytes(inner, false))
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		{Name: "Shared", Group: "DNSBL_A", LogFlag: "1", Rows: []string{"ads.example", "/" + inner + "/"}},
		{Name: "Shared", Group: "DNSBL_B", LogFlag: "1", Rows: []string{"ads.example", "/" + inner + "/"}},
	}}
	ram := RELOAD_RAM_HEADROOM_BYTES + 2*(2*RELOAD_BYTES_PER_ENTRY+program) + program
	dns, policy := coretest.Settings()
	if err := writeSettingsWithRAM(t, set, dns, policy, ram); !isRAMRefusal(err) {
		t.Errorf("WriteSnapshot of one regex row in two feeds of one name, room for one program = %v; want the refusal", err)
	}
}

// Two feeds of one name with different rows: the build reads the last one's rows for both, so the gate charges those.
func TestTheRAMGateChargesTheBodyTheBuildReads(t *testing.T) {
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		{Name: "Same", Group: "DNSBL_A", LogFlag: "1", Rows: []string{"ads.example"}},
		{Name: "Same", Group: "DNSBL_B", LogFlag: "1", Rows: heavyRegexRows("/", "/")},
	}}
	dns, policy := coretest.Settings()
	if err := writeSettingsWithRAM(t, set, dns, policy, regexGateRAM); !isRAMRefusal(err) {
		t.Errorf("WriteSnapshot whose last same-name feed holds heavy regex rows = %v; want the refusal", err)
	}
}

// A regex row the build does not compile retains no program: the gate charges it as an entry, so the box builds.
func TestTheRAMGateChargesNoProgramTheBuildDoesNotCompile(t *testing.T) {
	reducible := make([]string, 1000)
	for i := range reducible {
		reducible[i] = fmt.Sprintf(`/^ad%04d\.example$/`, i)
	}
	for name, c := range map[string]struct {
		feed     dnsbl.Feed
		regexCap bool
	}{
		"a permit feed's rows":      {feed: dnsbl.Feed{Mode: "permit", Rows: heavyRegexRows("/", "/")}},
		"rows over the length cap":  {feed: dnsbl.Feed{Rows: heavyRegexRows("/", "/")}, regexCap: true},
		"cosmetic rows":             {feed: dnsbl.Feed{Rows: heavyRegexRows("/##", "/")}},
		"rows of unsupported $opts": {feed: dnsbl.Feed{Rows: heavyRegexRows("/", "/$third-party")}},
		"rows that are no ABP rule": {feed: dnsbl.Feed{Rows: heavyRegexRows("//", "/")}},
		"rows folded to domains":    {feed: dnsbl.Feed{Rows: reducible}},
	} {
		t.Run(name, func(t *testing.T) {
			c.feed.Name, c.feed.Group, c.feed.LogFlag = "Rx", "DNSBL_R", "1"
			dns, policy := coretest.Settings()
			dns["regexCap"] = c.regexCap
			set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{c.feed}}
			if err := writeSettingsWithRAM(t, set, dns, policy, regexGateRAM); err != nil {
				t.Errorf("WriteSnapshot of %s on %d MiB = %v; want it built", name, regexGateRAM>>20, err)
			}
		})
	}
}

// The gate's sum cannot wrap around to a small number that fits.
func TestTheRAMGateSumCannotWrap(t *testing.T) {
	if reloadRAMGateBytesOK(math.MaxUint64/2+1, ramOf(RELOAD_RAM_HEADROOM_BYTES)) {
		t.Error("reloadRAMGateBytesOK(2^63) on the headroom alone approved; want it to decline")
	}
	if reloadRAMGateBytesOK(math.MaxUint64, ramOf(math.MaxUint64)) {
		t.Error("reloadRAMGateBytesOK(2^64-1) approved; want it to decline")
	}
}

// A row of more class escapes than a served rule holds is neither parsed nor served, so it costs the gate nothing and the
// box builds without it. (Parsing it would allocate about 400 MiB.)
func TestTheRAMGateNeitherParsesNorChargesARowOfManyClassEscapes(t *testing.T) {
	row := "/" + strings.Repeat(`\pL`, 20_000) + "/"
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := writeWithRAM(t, regexGateSet(row), regexGateRAM)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Errorf("WriteSnapshot of a %d-byte row of class escapes = %v; want it built without the row", len(row), err)
	}
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 64<<20 {
		t.Errorf("the gate and the build allocated %d MiB for one %d-byte row; want at most 64 MiB", spent>>20, len(row))
	}
}

// A served rule whose text holds a class costs what its program retains, not a worst case per byte of text: a 739-byte
// alternation and a 266-byte literal, each with a class, are built on the box.
func TestTheRAMGateChargesAServedClassRuleItsProgram(t *testing.T) {
	words := make([]string, 120)
	for i := range words {
		words[i] = fmt.Sprintf("w%03dq", i)
	}
	for name, row := range map[string]string{
		"a 739-byte alternation and a class": `/^(?:` + strings.Join(words, "|") + `)[0-9]\.example$/`,
		"a 266-byte literal and a class":     `/^` + strings.Repeat("a", 250) + `[a-z]\.example$/`,
	} {
		if err := writeWithRAM(t, regexGateSet(row), regexGateRAM); err != nil {
			t.Errorf("WriteSnapshot of %s on %d MiB = %v; want it built", name, regexGateRAM>>20, err)
		}
	}
}

// Once the entries alone are past the budget, no regex row is measured or charged: the gate charges the entries.
func TestTheRAMGateChargesNoRegexOnceTheEntriesArePastItsBudget(t *testing.T) {
	set := sourceSet(heavyRegexRows("", "")...)
	set.Feeds[0].Rows = append(set.Feeds[0].Rows, heavyRegexRows("/", "/")...)
	entries := 1 + 2*heavyRegexCount
	retained, counted := snapshotRetainedBytes(set, false, uint64(entries)*RELOAD_BYTES_PER_ENTRY-1)
	if want := uint64(entries) * RELOAD_BYTES_PER_ENTRY; retained != want || counted != entries {
		t.Errorf("snapshotRetainedBytes past the budget = %d bytes, %d entries; want the entries' %d bytes, %d", retained,
			counted, want, entries)
	}
}
