package decider

import "testing"

// A stored rule the build never writes means the file is not what the build wrote: a rule RE2 cannot parse, or one stored
// with neither (?is), which the build writes, nor (?i), which a file written before every served rule crossed newlines
// holds, refuses the snapshot whole, so Core keeps what it serves. The same file with a rule stored either way loads.
func TestCoresLoadRefusesASnapshotOfARuleTheBuildNeverWrites(t *testing.T) {
	file := func(pattern string) string {
		var hdr snapshotHeader
		hdr.Regex[0] = []fileRegex{{Name: "Rx#0", Pattern: pattern, Band: PRIO_FEED_BLOCK, GroupOwner: "DNSBL_R",
			GroupOrigin: "custom"}}
		return craftedSnapshot(t, hdr)
	}
	for _, pattern := range []string{`(?is)^ads?[0-9]*\.`, `(?i)^ads?[0-9]*\.`} {
		if loaded, err := loadSnapshotFile(file(pattern)); err != nil || loaded.regexDB.len() != 1 {
			t.Errorf("loadSnapshotFile of a rule stored as %s = %v; want it loaded", pattern, err)
		}
	}
	for name, pattern := range map[string]string{
		"a rule RE2 cannot parse":                   "(?is)[",
		"a rule stored with neither (?is) nor (?i)": `^ads?[0-9]*\.`,
		"a rule stored with another flag":           `(?s)^ads?[0-9]*\.`,
	} {
		if loaded, err := loadSnapshotFile(file(pattern)); err == nil {
			t.Errorf("loadSnapshotFile of %s = %d rules loaded; want the snapshot refused", name, loaded.regexDB.len())
		}
	}
}
