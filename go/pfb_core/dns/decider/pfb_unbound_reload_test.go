// Tests of the RAM gate of pfb_unbound.py's live DNSBL update (ADR-10), which the Update worker's snapshot build keeps, and the
// fixture modules other tests share. They mirror tests/test_adr10_watcher.py's TestRamGate.
package decider

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if !reloadRAMGateOK(1000, ramOf(4<<30)) {
		t.Errorf("1000 entries on 4 GiB: declined, want admitted")
	}
}

func TestReloadRAMGateDeclinesAReloadThatDoesNotFit(t *testing.T) {
	// 1.5M entries project to ~786 MiB of transient; 200 MiB cannot hold it.
	if reloadRAMGateOK(1_500_000, ramOf(200<<20)) {
		t.Errorf("1.5M entries on 200 MiB: admitted, want declined")
	}
}

// The projection is 2 x entries x 276 bytes plus 64 MiB of headroom: exactly that fits, one byte short does not. The
// numbers are Python's constants, written out so that a changed constant fails here.
func TestReloadRAMGateBoundaryIsExactlyTheProjectionPlusHeadroom(t *testing.T) {
	const entries = 10
	projected := uint64(2*entries*276 + 64*1024*1024)
	if !reloadRAMGateOK(entries, ramOf(projected)) {
		t.Errorf("total RAM = projected (%d): declined, want admitted", projected)
	}
	if reloadRAMGateOK(entries, ramOf(projected-1)) {
		t.Errorf("total RAM = projected-1 (%d): admitted, want declined", projected-1)
	}
}

func TestReloadRAMGateDeclinesWhenTotalRAMIsUnknown(t *testing.T) {
	if reloadRAMGateOK(1000, func() (uint64, bool) { return 1 << 40, false }) {
		t.Errorf("unknown total RAM: admitted, want declined (fail closed)")
	}
}

// --- c. the run-swap ---

// --- d. the watcher ---

// --- e. the applied marker ---

// --- f. the reload builder ---

// --- g. the runtime state a swap carries ---

// --- h. the swap race ---
