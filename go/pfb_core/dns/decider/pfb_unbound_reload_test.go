// Tests of the RAM gate of pfb_unbound.py's live DNSBL update (ADR-10), which the Update worker's snapshot build keeps, and the
// fixture modules other tests share. They mirror tests/test_adr10_watcher.py's TestRamGate.
package decider

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// rlQuietLog discards the log (it is written from several goroutines in the race tests); a test that reads the log
// captures it again afterwards.
func rlQuietLog(t *testing.T) {
	t.Helper()
	previous := logOutput
	logOutput = io.Discard
	t.Cleanup(func() { logOutput = previous })
}

// rlModule is a booted module.
func rlModule(t *testing.T) *pfbUnbound {
	t.Helper()
	rlQuietLog(t)
	m := modMust(t, modIniDir(t, "[MAIN]\npython_enable = true\n"))
	return m
}

// rlManifestModule is rlModule over a module directory holding a manifest and its feeds (opManifestModule).
func rlManifestModule(t *testing.T, main []string, feeds map[string][]string) (*pfbUnbound, string) {
	t.Helper()
	rlQuietLog(t)
	dir := opManifestModule(t, main, feeds)
	m := modMust(t, dir)
	return m, dir
}

// rlWriteFeeds rewrites the manifest and the raw feed files of a module directory.
func rlWriteFeeds(t *testing.T, dir string, feeds map[string][]string) {
	t.Helper()
	rows := []map[string]string{}
	for name, lines := range feeds {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, map[string]string{"raw": name, "feed": name, "group": name, "log_flag": "1", "provenance": "feed"})
	}
	manifest, err := json.Marshal(map[string]any{"version": 1, "config": map[string]any{}, "feeds": rows})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pfb_py_sources.json"), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
}

// --- b. the RAM gate ---

func ramOf(total uint64) func() (uint64, bool) { return func() (uint64, bool) { return total, true } }

func TestReloadRAMGateAdmitsAReloadThatFits(t *testing.T) {
	if !reloadRAMGateBytesOK(1000*RELOAD_BYTES_PER_ENTRY, ramOf(4<<30)) {
		t.Errorf("1000 entries on 4 GiB: declined, want admitted")
	}
}

func TestReloadRAMGateDeclinesAReloadThatDoesNotFit(t *testing.T) {
	// 1.5M entries project to ~786 MiB of transient; 200 MiB cannot hold it.
	if reloadRAMGateBytesOK(1_500_000*RELOAD_BYTES_PER_ENTRY, ramOf(200<<20)) {
		t.Errorf("1.5M entries on 200 MiB: admitted, want declined")
	}
}

// The projection is 2 x entries x 276 bytes plus 64 MiB of headroom: exactly that fits, one byte short does not. The
// numbers are Python's constants, written out so that a changed constant fails here.
func TestReloadRAMGateBoundaryIsExactlyTheProjectionPlusHeadroom(t *testing.T) {
	const entries = 10
	projected := uint64(2*entries*276 + 64*1024*1024)
	if !reloadRAMGateBytesOK(entries*276, ramOf(projected)) {
		t.Errorf("total RAM = projected (%d): declined, want admitted", projected)
	}
	if reloadRAMGateBytesOK(entries*276, ramOf(projected-1)) {
		t.Errorf("total RAM = projected-1 (%d): admitted, want declined", projected-1)
	}
}

func TestReloadRAMGateDeclinesWhenTotalRAMIsUnknown(t *testing.T) {
	if reloadRAMGateBytesOK(1000*RELOAD_BYTES_PER_ENTRY, func() (uint64, bool) { return 1 << 40, false }) {
		t.Errorf("unknown total RAM: admitted, want declined (fail closed)")
	}
}

// --- c. the run-swap ---

// --- d. the watcher ---

// --- e. the applied marker ---

// --- f. the reload builder ---

// --- g. the runtime state a swap carries ---

// --- h. the swap race ---

// A deny feed's row holds a regex for the build when parse_abp keeps it as one and it does not fold to a domain; the gate
// charges that pattern its program, and nothing when the length cap drops it or the build does not serve it.
func TestTheGateChargesEachRegexWhatItRetains(t *testing.T) {
	heavy := heavyRegexInner(0)
	compiled := func(row string) (string, bool) {
		r := reloadRowRegex(row, RULE_PROV_FEED, "F")
		if r == nil || r.badfilter || !reloadRuleCompiled(*r) {
			return "", false
		}
		return r.keyOrPattern, true
	}
	for _, row := range []string{"/" + heavy + "/", " @@/" + heavy + "/$important\t"} {
		if got, ok := compiled(row); !ok || got != heavy {
			t.Errorf("reloadRowRegex(%.20q...) = %.20q..., %v; want its pattern", row, got, ok)
		}
	}
	for _, row := range []string{"ads.example", "||zone.example^", `/^ad\.example$/`, "//x/"} {
		if got, ok := compiled(row); ok {
			t.Errorf("reloadRowRegex(%q) = %q; want no pattern the build compiles", row, got)
		}
	}
	// What the gate charges one row beside its entry, on a box of budget bytes.
	charged := func(row string, capped bool, budget uint64) uint64 {
		retained, _ := snapshotRetainedBytes(regexGateSet(row), nil, capped, budget)
		return retained - 2*RELOAD_BYTES_PER_ENTRY
	}
	if got, want := charged("/"+heavy+"/", false, 1<<30), regexrules.RetainedBytes(heavy, false); got != want || want == 0 {
		t.Errorf("the gate charges a served row %d; want the program's %d", got, want)
	}
	if got := charged("/"+heavy+"/$badfilter", false, 1<<30); got != 0 {
		t.Errorf("the gate charges a $badfilter row %d; want 0, as the build compiles none", got)
	}
	if got := charged("/"+heavy+"/", true, 1<<30); got != 0 {
		t.Errorf("the gate charges a %d-character row, capped, %d; want 0, as the cap drops it", len(heavy), got)
	}
	unserved := strings.Repeat(`\pL`, 2000)
	if got := charged("/"+unserved+"/", false, 1<<20); got != 0 {
		t.Errorf("the gate charges a %d-byte row the build does not serve %d on a 1 MiB budget; want 0", len(unserved), got)
	}
	if got, want := charged(`/\pL\pL/`, false, 2*RELOAD_BYTES_PER_ENTRY), regexrules.RetainedBytes(`\pL\pL`, false); got != want {
		t.Errorf("the gate charges a short served row %d on a budget of its entries; want it measured, %d", got, want)
	}
	if got := charged("/(?=x)/", false, 1<<30); got != 0 {
		t.Errorf("the gate charges a row RE2 refuses %d; want 0", got)
	}
}

// The refusal says what the gate projected: two copies of what the rows retain, up to the row that passed the budget.
func TestTheRAMGateRefusalSaysTheProjection(t *testing.T) {
	err := writeWithRAM(t, regexGateSet(heavyRegexRows("/", "/")...), regexGateRAM)
	retained := uint64(1+heavyRegexCount) * RELOAD_BYTES_PER_ENTRY
	for i := 0; retained <= reloadRAMBudget(regexGateRAM); i++ {
		retained += regexrules.RetainedBytes(heavyRegexInner(i), false)
	}
	want := fmt.Sprintf("the build of %d entries (projected over ~%d MiB)", 1+heavyRegexCount, 2*retained>>20)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("WriteSnapshot = %v; want it to say %q", err, want)
	}
}

// Once past the budget the gate stops: the rows after the one that overflows it are not compiled to be charged.
func TestTheRAMGateStopsCompilingOncePastItsBudget(t *testing.T) {
	rows := heavyRegexRows("/", "/")
	for i := range 1000 {
		rows = append(rows, fmt.Sprintf(`/\pL{%d}\pL\pL\pL\pL\pL\pL\pL\pL\pL\pL\pL\pL\pL\pL\pL/`, i+2))
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := writeWithRAM(t, regexGateSet(rows...), regexGateRAM)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "RAM-constrained") {
		t.Errorf("WriteSnapshot = %v; want the RAM gate's refusal", err)
	}
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 32<<20 {
		t.Errorf("the gate allocated %d MiB after its first row overflowed the budget; want at most 32 MiB", spent>>20)
	}
}

// Two feeds of one name, the first with heavy regex rows and the last without: build() reads the last one's rows for
// both, so nothing heavy is built and the box builds.
func TestTheRAMGateDoesNotChargeABodyTheBuildDoesNotRead(t *testing.T) {
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		{Name: "Same", Group: "DNSBL_A", LogFlag: "1", Rows: heavyRegexRows("/", "/")},
		{Name: "Same", Group: "DNSBL_B", LogFlag: "1", Rows: []string{"ads.example"}},
	}}
	if err := writeWithRAM(t, set, regexGateRAM); err != nil {
		t.Errorf("WriteSnapshot whose last same-name feed holds only a domain = %v; want it built", err)
	}
}

// A box with less RAM than the headroom has no budget at all.
func TestABoxUnderTheHeadroomHasNoBudget(t *testing.T) {
	if reloadRAMGateBytesOK(0, ramOf(RELOAD_RAM_HEADROOM_BYTES-1)) {
		t.Error("reloadRAMGateBytesOK(0) one byte under the headroom approved; want it to decline")
	}
}
