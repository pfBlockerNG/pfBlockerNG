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
	settings, _, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	built, err := snapshotFromSet(smallSet(), settings)
	if err != nil {
		t.Fatal(err)
	}
	for i, db := range []*regexDB{built.regexDB, built.allowRegexDB, built.userRegexDB, built.userAllowRegexDB} {
		db.set(fmt.Sprintf("old_%d", i), &regexEntry{re: program, band: 1})
	}
	return built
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
