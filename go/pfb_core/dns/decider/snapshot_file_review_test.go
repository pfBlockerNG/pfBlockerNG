// The DNSBL snapshot file's review findings (issue #4303, slice B-b): a build that panics or that the RAM gate declines is an
// error that keeps the file; the same input gives the same bytes; the version is judged before the digest; a leftover temp file
// is replaced; the build follows the TLD Wildcard switch, keeps a `.host^` zone's apex and a padded TOP1M row.
package decider

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// writeSmall writes smallSet with Core's default settings to path.
func writeSmall(t *testing.T, path string) error {
	t.Helper()
	dns, policy := coretest.Settings()
	_, err := WriteSnapshot(path, smallSet(), dns, policy)
	return err
}

// A panic in the build is an error that keeps the file it had: the Update worker goes on.
func TestASnapshotBuildThatPanicsIsAnErrorAndKeepsTheFile(t *testing.T) {
	path := writtenSnapshot(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	saved := compileRegexText
	t.Cleanup(func() { compileRegexText = saved })
	compileRegexText = func(string, bool) (*regexp.Regexp, error) { panic("compile exploded") }
	err = writeSmall(t, path)
	if err == nil || !strings.Contains(err.Error(), "compile exploded") {
		t.Errorf("WriteSnapshot = %v, want the panic as an error", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Error("a build that panicked changed the snapshot file")
	}
}

// The worker asks the reload's RAM gate before it builds: a box the projection does not fit keeps the file it had.
func TestTheRAMGateDeclinesTheBuildAndKeepsTheFile(t *testing.T) {
	path := writtenSnapshot(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	snapshotTotalRAM = func() (uint64, bool) { return RELOAD_RAM_HEADROOM_BYTES, true }
	if err := writeSmall(t, path); err == nil || !strings.Contains(err.Error(), "RAM") {
		t.Errorf("WriteSnapshot = %v, want the RAM gate's refusal", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Error("a build the RAM gate declined changed the snapshot file")
	}
	snapshotTotalRAM = func() (uint64, bool) { return 1 << 40, true }
	if err := writeSmall(t, path); err != nil {
		t.Errorf("WriteSnapshot with RAM to spare = %v", err)
	}
}

// manySet is a set whose every table holds many keys, so that map order would show in the bytes.
func manySet() dnsbl.Set {
	set := smallSet()
	set.Whitelist = nil
	for i := range 200 {
		set.Feeds[0].Rows = append(set.Feeds[0].Rows, fmt.Sprintf("d%03d.example", i), fmt.Sprintf("||z%03d.example^", i),
			fmt.Sprintf("@@||w%03d.example^", i), fmt.Sprintf("bad%03d", i))
		set.Whitelist = append(set.Whitelist, fmt.Sprintf("allow%03d.example", i))
		set.SafeSearch = append(set.SafeSearch, dnsbl.SafeSearch{Host: fmt.Sprintf("s%03d.example", i), A: "192.0.2.1", AAAA: "::1"})
		set.Top1m = append(set.Top1m, fmt.Sprintf("t%03d.example", i))
	}
	return set
}

// The same input gives the same bytes.
func TestTheSameInputWritesTheSameBytes(t *testing.T) {
	dns, policy := coretest.Settings()
	dir := t.TempDir()
	var files [3][]byte
	for i := range files {
		path := filepath.Join(dir, fmt.Sprintf("s%d", i))
		if _, err := WriteSnapshot(path, manySet(), dns, policy); err != nil {
			t.Fatal(err)
		}
		files[i], _ = os.ReadFile(path)
	}
	if !bytes.Equal(files[0], files[1]) || !bytes.Equal(files[0], files[2]) {
		t.Error("three writes of one input gave different bytes")
	}
}

// The version is read before the digest: a file of another version is refused as that, whatever its digest.
func TestAnotherVersionIsRefusedBeforeTheDigestIsChecked(t *testing.T) {
	data, err := os.ReadFile(writtenSnapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(data[len(snapshotMagic):], snapshotVersion+1) // the digest no longer matches either
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSnapshotFile(path); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("loadSnapshotFile = %v, want a version refusal", err)
	}
}

// The write goes through path.tmp: a leftover of an interrupted write is replaced and gone after the next one, and a write
// that fails removes its own.
func TestTheTempFileIsReplacedAndRemoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dnsbl.snapshot")
	if err := os.WriteFile(path+".tmp", bytes.Repeat([]byte("left over "), 1<<16), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeSmall(t, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("the leftover temp file stays after a write: %v", err)
	}
	if _, err := loadSnapshotFile(path); err != nil {
		t.Errorf("the file written over a leftover does not load: %v", err)
	}

	blocked := filepath.Join(dir, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil { // a rename over a full folder fails
		t.Fatal(err)
	}
	if err := writeSmall(t, blocked); err == nil {
		t.Fatal("a write over a folder succeeded")
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 2 {
		t.Errorf("the folder holds %q, want the snapshot and the blocking folder alone", names)
	}
}

// The TLD lists reach the build only while TLD Wildcard is on, as the manifest carries them.
func TestTheTLDBlacklistNeedsTheWildcard(t *testing.T) {
	settings := newModuleSettings("")
	for _, wildcard := range []bool{false, true} {
		set := smallSet()
		set.TLDWildcard, set.TLDBlacklist = wildcard, []string{"zz"}
		s, err := snapshotFromSet(set, &settings, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := s.zoneDB["zz"]; ok != wildcard {
			t.Errorf("TLD Wildcard %t: zone zz present %t", wildcard, ok)
		}
	}
}

// A `.host^` zone keeps the payload next in rank that blocks its host (issue #4284) through the file.
func TestAHostCaretZoneKeepsItsApexThroughTheFile(t *testing.T) {
	settings := newModuleSettings("")
	set := smallSet()
	set.Feeds = []dnsbl.Feed{{Name: "B", Group: "DNSBL_B", LogFlag: "2", Rows: []string{".host.example^"}},
		{Name: "A", Group: "DNSBL_A", LogFlag: "1", Rows: []string{"||host.example^"}}}
	built, err := snapshotFromSet(set, &settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e := built.zoneDB["host.example"]; e == nil || !e.subdomainsOnly || e.apex == nil {
		t.Fatalf("the build gives no .host^ zone with an apex: %+v", e)
	}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, built); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diffs := snapshotFileDiffs(loaded, built); len(diffs) > 0 {
		t.Errorf("the loaded snapshot differs: %q", diffs)
	}
	if e := loaded.zoneDB["host.example"]; e == nil || e.apex == nil || e.apex.log != "1" {
		t.Errorf("the loaded .host^ zone lost its apex: %+v", e)
	}
}

// A TOP1M row padded with spaces names its domain, as the sidecar's line does.
func TestASpacePaddedTop1mRowFiltersItsZone(t *testing.T) {
	settings := newModuleSettings("")
	set := smallSet()
	set.Top1m = []string{"  top.example \t"}
	s, err := snapshotFromSet(set, &settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e := s.zoneDB["top.example"]; e == nil || !e.hasTop1m || len(e.top1m) != 1 {
		t.Errorf("the padded TOP1M row does not filter its zone: %+v", e)
	}
}
