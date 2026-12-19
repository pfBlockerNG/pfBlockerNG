package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// snapshotWithRule is the built snapshot of writtenSnapshot's settings, with program added to each of the four regex
// tables as old_<i>.
func snapshotWithRule(t *testing.T, program *regexp.Regexp) *snapshot {
	t.Helper()
	dns, policy := coretest.Settings()
	settings, tables, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	built, err := snapshotFromSet(smallSet(), settings, tables.userRegexDB)
	if err != nil {
		t.Fatal(err)
	}
	for i, db := range []*regexDB{built.regexDB, built.allowRegexDB, built.userRegexDB, built.userAllowRegexDB} {
		db.set(fmt.Sprintf("old_%d", i), &regexEntry{re: program, band: 1})
	}
	return built
}

// A snapshot file written before every served rule crossed newlines stores its rules' programs as (?i). Loaded now, each of
// the four tables serves them crossing newlines too, as a rule built now does, still case-insensitive and still anchored:
// an upgraded box does not wait for its next DNSBL Update.
func TestASnapshotWrittenBeforeRulesCrossedNewlinesServesThemCrossingNewlines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, snapshotWithRule(t, regexp.MustCompile(`(?i)^(.+\.)?tracker\.example$`))); err != nil {
		t.Fatalf("writeSnapshotFile: %v", err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, db := range []*regexDB{loaded.regexDB, loaded.allowRegexDB, loaded.userRegexDB, loaded.userAllowRegexDB} {
		name := fmt.Sprintf("old_%d", i)
		e, ok := db.get(name)
		if !ok || e.re == nil {
			t.Fatalf("table %d: %s not loaded: %v", i, name, regexRows(db))
		}
		for name, want := range map[string]bool{"x\n.tracker.example": true, "X.TRACKER.example": true, "tracker.example.net": false} {
			if got := e.re.MatchString(name); got != want {
				t.Errorf("table %d: loaded rule %s matches %q = %v; want %v", i, e.re, name, got, want)
			}
		}
	}
}

// A rule this code builds is stored as (?is) and loads as the same program text: nothing is added twice.
func TestASnapshotRuleBuiltNowLoadsAsTheSameProgram(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, snapshotWithRule(t, regexp.MustCompile(`(?is)^beacon\.`))); err != nil {
		t.Fatalf("writeSnapshotFile: %v", err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := loaded.userRegexDB.get("old_2")
	if !ok || e.re.String() != `(?is)^beacon\.` || strings.Count(e.re.String(), "(?") != 1 {
		t.Errorf("loaded program = %v; want `(?is)^beacon\\.` unchanged", e)
	}
}
