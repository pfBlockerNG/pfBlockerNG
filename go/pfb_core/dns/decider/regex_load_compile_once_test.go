package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"testing"
)

// Core's load compiles each snapshot regex rule once, through the decider's compile, and serves the program that compile
// returned: measuring the rule reuses it, never compiling the rule a second time.
func TestCoresLoadCompilesEachRegexRuleOnce(t *testing.T) {
	s := newSnapshot()
	for i := range 3 {
		s.regexDB.set(fmt.Sprintf("Feed#%d", i), &regexEntry{re: regexp.MustCompile(fmt.Sprintf(`(?is)^ads%d[0-9]+\.example$`, i)),
			band: PRIO_FEED_BLOCK, groupOwner: "DNSBL_F", groupOrigin: "custom"})
	}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, s); err != nil {
		t.Fatal(err)
	}
	real := compileRegexText
	compiled := map[*regexp.Regexp]bool{}
	compileRegexText = func(text string, capped bool) (*regexp.Regexp, error) {
		re, err := real(text, capped)
		if re != nil {
			compiled[re] = true
		}
		return re, err
	}
	t.Cleanup(func() { compileRegexText = real })

	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatalf("loadSnapshotFile = %v", err)
	}
	if len(compiled) != 3 {
		t.Errorf("the load compiled %d rules through the decider's compile; want each of the 3 once", len(compiled))
	}
	for name, entry := range loaded.regexDB.items() {
		if !compiled[entry.re] {
			t.Errorf("rule %s serves a program the decider's compile did not return; want the one compile served", name)
		}
	}
}
