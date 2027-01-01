package decider

import "testing"

// A stored rule the build never writes means the file is not what the build wrote: a rule RE2 cannot parse, or one stored
// without the (?is) that the build writes, refuses the snapshot whole, so Core keeps what it serves. The same file with a good rule loads.
func TestCoresLoadRefusesASnapshotOfARuleTheBuildNeverWrites(t *testing.T) {
	file := func(pattern string) string {
		var hdr snapshotHeader
		hdr.Regex[0] = []fileRegex{{Name: "Rx#0", Pattern: pattern, Band: PRIO_FEED_BLOCK, GroupOwner: "DNSBL_R",
			GroupOrigin: "custom"}}
		return craftedSnapshot(t, hdr)
	}
	if loaded, err := loadSnapshotFile(file(`(?is)^ads?[0-9]*\.`)); err != nil || loaded.regexDB.len() != 1 {
		t.Errorf("loadSnapshotFile of a good rule = %v; want it loaded", err)
	}
	for name, pattern := range map[string]string{
		"a rule RE2 cannot parse":         "(?is)[",
		"a rule stored without a flag":    `^ads?[0-9]*\.`,
		"a rule stored with one flag":     `(?i)^ads?[0-9]*\.`,
		"a rule stored with another flag": `(?s)^ads?[0-9]*\.`,
	} {
		if loaded, err := loadSnapshotFile(file(pattern)); err == nil {
			t.Errorf("loadSnapshotFile of %s = %d rules loaded; want the snapshot refused", name, loaded.regexDB.len())
		}
	}
}
