// issue #3848: a decider that has lost a part of its work keeps serving and says what it lost. Frontend.Degraded lists the
// parts, named as the gateway's control-socket status names them (dnsbl, dnsbl_settings, statistics, observer), in that order,
// each with the message the module already logs.
package decider

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// requireDegraded fails unless f serves without exactly the parts in want, in that order.
func requireDegraded(t *testing.T, f *Frontend, when string, want ...string) []DegradedPart {
	t.Helper()
	got := f.Degraded()
	names := make([]string, len(got))
	for i, p := range got {
		names[i] = p.Part
	}
	if !reflect.DeepEqual(names, append([]string{}, want...)) {
		t.Fatalf("%s: serves without %q, want %q; rows: %+v", when, names, want, got)
	}
	return got
}

func manifestPath(dir string) string { return filepath.Join(dir, "pfb_py_sources.json") }

// A statistics database that cannot be opened turns the counters off, not DNS: the status says so.
func TestAStatisticsDatabaseThatCannotBeOpenedReportsTheStatisticsAsLost(t *testing.T) {
	f := newFrontend(statsOutageModule(t))
	got := requireDegraded(t, f, "both databases unopenable", "statistics")
	if !strings.Contains(got[0].Reason, "Failed to open pfb_py_resolver.sqlite database") {
		t.Errorf("reason = %q, want the first failure the module logs", got[0].Reason)
	}
}

// A database that opens on a later try ends its loss.
func TestAStatisticsDatabaseThatOpensLaterEndsTheLoss(t *testing.T) {
	r := newSqlRig(t, "", nil)
	f := newFrontend(r.m)
	for _, p := range f.Degraded() {
		if p.Part == "statistics" {
			t.Fatalf("a healthy module reports the statistics as lost: %+v", p)
		}
	}
	blocked := r.path(dbDnsbl)
	if err := os.MkdirAll(filepath.Join(blocked, "keep"), 0o755); err != nil { // neither openable nor removable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "keep", "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	wanted := &pfbSettings{pythonBlacklist: true}
	r.m.openDnsblStatsDbIfWanted(wanted)
	got := f.Degraded()
	if len(got) != 1 || got[0].Part != "statistics" || !strings.Contains(got[0].Reason, "Failed to open pfb_py_dnsbl.sqlite database") {
		t.Fatalf("after the failed open: %+v, want the statistics", got)
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	r.m.openDnsblStatsDbIfWanted(wanted)
	if got := f.Degraded(); len(got) != 0 {
		t.Fatalf("after the database opened: %+v, want nothing lost", got)
	}
}

// An observer socket that cannot be bound costs upstream-block detection, not DNS.
func TestAnObserverSocketThatCannotBeBoundReportsTheObserverAsLost(t *testing.T) {
	rlQuietLog(t)
	dir := shortDir(t)
	writeBlocking(t, filepath.Join(dir, "dnsbl.snapshot")) // a DNSBL without a snapshot is lost: this test is about the observer
	healthy := openOK(t, Options{LogDir: testLogDir, ModuleDir: dir, Observer: true})
	requireDegraded(t, healthy, "an observer that bound")
	healthy.Close() // frees the path for the next bind
	if err := os.WriteFile(observerPath(dir), []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := openOK(t, Options{LogDir: testLogDir, ModuleDir: dir, Observer: true})
	got := requireDegraded(t, f, "an observer path held by a file", "observer")
	if want := "upstream-block detection is off: cannot listen on pfb_upstream.sock: pfb_upstream.sock exists and is not a socket"; got[0].Reason != want {
		t.Errorf("reason = %q, want %q", got[0].Reason, want)
	}
}

func TestADeciderWithNoModuleReportsNothingLost(t *testing.T) {
	requireDegraded(t, openOK(t, Options{LogDir: testLogDir, NoModule: true}), "no module")
}

// The gateway merges the decider's parts into its own list in one fixed order, so the decider's own order is that order too.
func TestADeciderThatLostEverythingReportsTheDNSBLSettingsStatisticsAndObserverInContractOrder(t *testing.T) {
	rlQuietLog(t)
	previous := dbRetrySleep
	dbRetrySleep = func(time.Duration) {}
	t.Cleanup(func() { dbRetrySleep = previous })
	dir := shortDir(t) // no snapshot: the DNSBL is lost
	for _, name := range sqlFileNames {
		if err := os.MkdirAll(filepath.Join(dir, name, "keep"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "keep", "file"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(observerPath(dir), []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := openOK(t, Options{LogDir: testLogDir, ModuleDir: dir, Observer: true})
	if err := f.SetSettings(map[string]any{}, map[string]any{}); err == nil { // settings that do not read keep the ones served
		t.Fatal("SetSettings took settings that do not read")
	}
	requireDegraded(t, f, "everything lost", "dnsbl", "dnsbl_settings", "statistics", "observer")
}
