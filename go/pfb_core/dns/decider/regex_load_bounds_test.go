package decider

import "testing"

// A stored rule the build never writes means the file is not what the build wrote: a rule RE2 cannot parse, or one not
// compiled case-insensitively, refuses the snapshot whole, so Core keeps what it serves. The same file with a rule the build
// writes loads.
func TestCoresLoadRefusesASnapshotOfARuleTheBuildNeverWrites(t *testing.T) {
	file := func(pattern string) string {
		var hdr snapshotHeader
		hdr.Regex[0] = []fileRegex{{Name: "Rx#0", Pattern: pattern, Band: PRIO_FEED_BLOCK, GroupOwner: "DNSBL_R",
			GroupOrigin: "custom"}}
		return craftedSnapshot(t, hdr)
	}
	if loaded, err := loadSnapshotFile(file(`(?i)^ads?[0-9]*\.`)); err != nil || loaded.regexDB.len() != 1 {
		t.Fatalf("loadSnapshotFile of a rule the build writes = %v; want it loaded", err)
	}
	for name, pattern := range map[string]string{
		"a rule RE2 cannot parse":       "(?i)[",
		"a rule not compiled with (?i)": `^ads?[0-9]*\.`,
	} {
		if loaded, err := loadSnapshotFile(file(pattern)); err == nil {
			t.Errorf("loadSnapshotFile of %s = %d rules loaded; want the snapshot refused", name, loaded.regexDB.len())
		}
	}
}
