package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// A rule a snapshot file written before every served rule crossed newlines stores as (?i) is held to the same caps as one
// built now: over a cap it is dropped and logged, and the rest of the file loads, each rule crossing newlines.
func TestCoresLoadHoldsARuleStoredAsCaseInsensitiveOnlyToTheCaps(t *testing.T) {
	out := bldCaptureLog(t)
	s := newSnapshot()
	s.regexDB.set("Rx#0", &regexEntry{re: regexp.MustCompile(`(?i)^ads?.[0-9]*\.example$`), band: PRIO_FEED_BLOCK,
		groupOwner: "DNSBL_R", groupOrigin: "custom"})
	s.regexDB.set("Rx#1", &regexEntry{re: regexp.MustCompile(`(?i)` + strings.Repeat(`\pL`, 5)), band: PRIO_FEED_BLOCK,
		groupOwner: "DNSBL_R", groupOrigin: "custom"})
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatalf("loadSnapshotFile = %v; want the snapshot loaded without the rule over the cap", err)
	}
	if _, over := loaded.regexDB.get("Rx#1"); over || loaded.regexDB.len() != 1 {
		t.Errorf("loaded rules %v; want Rx#0 only (Rx#1 is over the escape cap)", regexRows(loaded.regexDB))
	}
	if !strings.Contains(out.String(), "dropping snapshot regex Rx#1") {
		t.Errorf("log = %q; want the drop of Rx#1 logged", out.String())
	}
	if e, ok := loaded.regexDB.get("Rx#0"); !ok || e.re.String() != `(?is)^ads?.[0-9]*\.example$` ||
		!e.re.MatchString("ad\n1.example") {
		t.Errorf("loaded Rx#0 = %v; want it served as (?is), crossing a newline", e)
	}
}

// atCapRegexInner(i) is a served rule of exactly REGEX_MAX_PATTERN_BYTES bytes, heavy like heavyRegexInner.
func atCapRegexInner(i int) string {
	head, tail := `^xn--[\pL\pN-]+\.(?:[\pL]{2,})\.`, fmt.Sprintf(`%02d$`, i)
	return head + strings.Repeat("a", regexrules.REGEX_MAX_PATTERN_BYTES-len(head)-len(tail)) + tail
}

// The RAM gate charges a Regex List rule its pattern as written, without the flags a served rule is compiled with: a rule
// right at the length cap is charged its program, as the build serves it, not refused as over the cap.
func TestTheRAMGateChargesARegexListRuleAtTheLengthCapItsProgram(t *testing.T) {
	dns, policy := coretest.Settings()
	policy["regex"] = true
	var list []any
	for i := range heavyRegexCount {
		rule := atCapRegexInner(i)
		if _, err := regexrules.Compile(rule, false); err != nil || len(rule) != regexrules.REGEX_MAX_PATTERN_BYTES {
			t.Fatalf("rule %d: %d bytes, Compile = %v; want a served rule at the cap", i, len(rule), err)
		}
		list = append(list, map[string]any{"pattern": rule})
	}
	policy["regexList"] = list
	if err := writeSettingsWithRAM(t, regexGateSet(), dns, policy, regexGateRAM); !isRAMRefusal(err) {
		t.Errorf("WriteSnapshot with %d heavy Regex List rules at the length cap on %d MiB = %v; want the RAM gate's refusal",
			heavyRegexCount, regexGateRAM>>20, err)
	}
}
