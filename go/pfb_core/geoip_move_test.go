package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Issue #4450: Core's GeoIP left the shared /usr/local/share/GeoIP for its own folder. At start Core moves what 4.0, the one
// upgrade source, kept there (--geoip-from): its downloads, regular files, and its country folder, so an upgraded box keeps its
// GeoIP lists without a download. What is not Core's stays where it is: another program's GeoLite2 edition, the archives'
// notices, and any other file.
func TestCoreMovesItsGeoIPFromTheOldShare(t *testing.T) {
	from, dir := t.TempDir(), filepath.Join(t.TempDir(), "pfb_core", "geoip")
	writeFile(t, filepath.Join(from, "GeoLite2-Country.mmdb"), "mmdb")
	writeFile(t, filepath.Join(from, "GeoLite2-Country-Blocks-IPv4.csv"), "blocks")
	writeFile(t, filepath.Join(from, "asn.mmdb"), "asn mmdb")
	writeFile(t, filepath.Join(from, "asn.csv"), "asn csv")
	writeFile(t, filepath.Join(from, "cc", "US_v4.txt"), "1.2.3.0/24\n")
	writeFile(t, filepath.Join(from, "cc", ".pfb_generation.lock"), "")
	foreign := map[string]string{"other.dat": "another package's", "GeoLite2-City.mmdb": "geoipupdate's", "COPYRIGHT.txt": "a notice"}
	for name, content := range foreign {
		writeFile(t, filepath.Join(from, name), content)
	}
	// the package's own setup made an empty country folder in the new share before Core started
	if err := os.MkdirAll(filepath.Join(dir, "cc"), 0o755); err != nil {
		t.Fatal(err)
	}

	moveGeoIP(from, dir, t.Logf)

	for name, want := range map[string]string{"GeoLite2-Country.mmdb": "mmdb", "GeoLite2-Country-Blocks-IPv4.csv": "blocks",
		"asn.mmdb": "asn mmdb", "asn.csv": "asn csv", "cc/US_v4.txt": "1.2.3.0/24\n"} {
		if got := readFile(t, filepath.Join(dir, name)); got != want {
			t.Errorf("Core's %s = %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"GeoLite2-Country.mmdb", "GeoLite2-Country-Blocks-IPv4.csv", "asn.mmdb", "asn.csv", "cc"} {
		if _, err := os.Lstat(filepath.Join(from, name)); !os.IsNotExist(err) {
			t.Errorf("the old %s is still there after the move: %v", name, err)
		}
	}
	for name, content := range foreign {
		if got := readFile(t, filepath.Join(from, name)); got != content {
			t.Errorf("%s is not Core's, and left the old share: %q", name, got)
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s is not Core's, and was moved into Core's share", name)
		}
	}
}

// What Core already has in its own share is kept, and only a regular file or the country folder moves, never a link.
func TestCoreKeepsItsGeoIPAndMovesNoForeignLink(t *testing.T) {
	from, dir := t.TempDir(), t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	writeFile(t, secret, "not GeoIP")
	writeFile(t, filepath.Join(from, "GeoLite2-Country.mmdb"), "old")
	writeFile(t, filepath.Join(dir, "GeoLite2-Country.mmdb"), "Core's own")
	if err := os.Symlink(secret, filepath.Join(from, "asn.mmdb")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(secret), filepath.Join(from, "cc")); err != nil {
		t.Fatal(err)
	}
	// a link Core's downloader made on a nightly box: nightly-to-nightly needs no migration (owner, 2026-12-07)
	writeFile(t, filepath.Join(from, "..GeoLite2-Country.tar.gz.1.0a1b2c3d", "GeoLite2-Country-Blocks-IPv6.csv"), "nightly")
	if err := os.Symlink("..GeoLite2-Country.tar.gz.1.0a1b2c3d/GeoLite2-Country-Blocks-IPv6.csv",
		filepath.Join(from, "GeoLite2-Country-Blocks-IPv6.csv")); err != nil {
		t.Fatal(err)
	}

	moveGeoIP(from, dir, t.Logf)

	if got := readFile(t, filepath.Join(dir, "GeoLite2-Country.mmdb")); got != "Core's own" {
		t.Errorf("Core's own mmdb = %q, want it kept", got)
	}
	for _, name := range []string{"asn.mmdb", "cc", "GeoLite2-Country-Blocks-IPv6.csv"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("the link %s was moved into Core's share", name)
		}
	}
	if got := readFile(t, secret); got != "not GeoIP" {
		t.Errorf("a link's target = %q, want it unchanged", got)
	}
}

// Issue #4450: Core's ASN table is Core's own file. When it has none, or an older one than the table the package ships
// (--asn-table-seed), Core starts from a copy of the package's, which stays as shipped; a newer table of Core's is kept, and a
// seed that is a link is not read.
func TestCoreSeedsItsASNTableFromThePackages(t *testing.T) {
	seedDir := t.TempDir()
	seed := filepath.Join(seedDir, "pfblockerng_asn.txt")
	writeFile(t, seed, "AS1 shipped\n")
	table := filepath.Join(t.TempDir(), "pfb_core", "pfblockerng_asn.txt")

	seedASNTable(seed, table, t.Logf)

	if got := readFile(t, table); got != "AS1 shipped\n" {
		t.Errorf("Core's table = %q, want the package's", got)
	}
	if got := readFile(t, seed); got != "AS1 shipped\n" {
		t.Errorf("the package's table = %q, want it left as shipped", got)
	}

	writeFile(t, table, "AS1 downloaded\n")
	seedASNTable(seed, table, t.Logf)
	if got := readFile(t, table); got != "AS1 downloaded\n" {
		t.Errorf("Core's own table = %q, want it kept", got)
	}

	// a package upgrade ships a newer table than Core's, as it replaced the one in the web folder before
	writeFile(t, seed, "AS1 shipped again\n")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(table, old, old); err != nil {
		t.Fatal(err)
	}
	seedASNTable(seed, table, t.Logf)
	if got := readFile(t, table); got != "AS1 shipped again\n" {
		t.Errorf("Core's older table = %q, want the newer one the package ships", got)
	}

	linked := filepath.Join(t.TempDir(), "pfblockerng_asn.txt")
	link := filepath.Join(seedDir, "link.txt")
	if err := os.Symlink(seed, link); err != nil {
		t.Fatal(err)
	}
	seedASNTable(link, linked, t.Logf)
	if _, err := os.Lstat(linked); !os.IsNotExist(err) {
		t.Error("Core read its table through a link")
	}
}

// Core moves the old GeoIP and starts its ASN table at start, before an Update or pfB-DNS reads them.
func TestCoreStartsWithTheGeoIPOfTheOldShare(t *testing.T) {
	dir := scratchDir(t)
	old, geo, seed, table := filepath.Join(dir, "old"), filepath.Join(dir, "geoip"), filepath.Join(dir, "seed.txt"), filepath.Join(dir, "asn.txt")
	writeFile(t, filepath.Join(old, "cc", "US_v4.txt"), "1.2.3.0/24\n")
	writeFile(t, filepath.Join(old, "GeoLite2-Country.mmdb"), "mmdb")
	writeFile(t, seed, "AS1 shipped\n")

	startCore(t, dir, "--geoip-dir", geo, "--geoip-from", old, "--asn-table", table, "--asn-table-seed", seed)

	if got := readFile(t, filepath.Join(geo, "cc", "US_v4.txt")); got != "1.2.3.0/24\n" {
		t.Errorf("Core's country list = %q", got)
	}
	if got := readFile(t, filepath.Join(geo, "cc", ".country.mmdb")); got != "mmdb" {
		t.Errorf("the database of the lookups = %q", got)
	}
	if got := readFile(t, table); got != "AS1 shipped\n" {
		t.Errorf("Core's ASN table = %q", got)
	}
}

// Review of #4450: an earlier build's driver could create its GeoIP lock file
// in the empty country folder the package made in Core's share. A country folder that holds no list is still the package's
// empty one: 4.0's moves over it.
func TestCoreMovesItsCountryFolderOverOneHoldingOnlyItsLock(t *testing.T) {
	from, dir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(from, "cc", "US_v4.txt"), "1.2.3.0/24\n")
	writeFile(t, filepath.Join(dir, "cc", ".pfb_generation.lock"), "")

	moveGeoIP(from, dir, t.Logf)

	if got := readFile(t, filepath.Join(dir, "cc", "US_v4.txt")); got != "1.2.3.0/24\n" {
		t.Errorf("Core's country list = %q, want 4.0's", got)
	}
}

// Review of #4450: a package's files carry its source commit's time (SOURCE_DATE_EPOCH), not the time it is installed. A later
// package's table is newer than the one Core started from even when Core copied that one after the later commit, so it
// replaces Core's copy; a table Core's Update wrote since is still kept.
func TestCoreTakesALaterPackagesASNTable(t *testing.T) {
	seed, table := filepath.Join(t.TempDir(), "pfblockerng_asn.txt"), filepath.Join(t.TempDir(), "pfblockerng_asn.txt")
	stamp := func(path string, at time.Time) {
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, seed, "AS1 4.1.0\n")
	stamp(seed, time.Now().Add(-72*time.Hour)) // 4.1.0's commit
	seedASNTable(seed, table, t.Logf)          // installed now

	writeFile(t, seed, "AS1 4.1.1\n")
	stamp(seed, time.Now().Add(-48*time.Hour)) // 4.1.1's commit: after 4.1.0's, before 4.1.0 was installed
	seedASNTable(seed, table, t.Logf)
	if got := readFile(t, table); got != "AS1 4.1.1\n" {
		t.Errorf("Core's table = %q, want the later package's", got)
	}

	writeFile(t, table, "AS1 downloaded\n") // Core's Update rewrote it
	seedASNTable(seed, table, t.Logf)
	if got := readFile(t, table); got != "AS1 downloaded\n" {
		t.Errorf("Core's own table = %q, want it kept", got)
	}
}

// Review of #4450 (CodeRabbit): only the country folder is replaced, and only while it holds nothing or the driver's lock file
// alone; a folder holding any other file, a hidden one included, is kept.
func TestCoreKeepsACountryFolderHoldingAnythingButTheLock(t *testing.T) {
	from, dir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(from, "cc", "US_v4.txt"), "1.2.3.0/24\n")
	writeFile(t, filepath.Join(dir, "cc", ".metadata"), "kept")

	moveGeoIP(from, dir, t.Logf)

	if got := readFile(t, filepath.Join(dir, "cc", ".metadata")); got != "kept" {
		t.Errorf("a file in Core's country folder = %q, want it kept", got)
	}
}

// Scenario (#291): the lookups work from the first start on, before an Update makes lists that bring their database with them
// GIVEN the country lists and MaxMind's database of an earlier version, the database reached through links as its download leaves it
// WHEN Core starts THEN the database is beside the lists, a file of its own that stays when the download's goes
// WHEN there is one already, or no list THEN nothing changes.
func TestTheDatabaseOfAnEarlierVersionIsPutBesideItsLists(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "..GeoLite2-Country.tar.gz.1.0a1b2c3d", "GeoLite2-Country.mmdb")
	writeFile(t, database, "mmdb")
	if err := os.Symlink("..GeoLite2-Country.tar.gz.1.0a1b2c3d/GeoLite2-Country.mmdb", filepath.Join(dir, "GeoLite2-Country.mmdb")); err != nil {
		t.Fatal(err)
	}
	quiet := func(format string, args ...any) { t.Errorf("logged: "+format, args...) }
	linkCountryDatabase(dir, filepath.Join(dir, "cc"), quiet)
	if _, err := os.Lstat(filepath.Join(dir, "cc")); !os.IsNotExist(err) {
		t.Errorf("without lists: the country folder is there (%v)", err)
	}
	writeFile(t, filepath.Join(dir, "cc", ".geoip_isos"), "US\n")
	linkCountryDatabase(dir, filepath.Join(dir, "cc"), quiet)
	if err := os.Remove(database); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dir, "cc", ".country.mmdb")); got != "mmdb" {
		t.Errorf("beside the lists: %q", got)
	}
	linkCountryDatabase(dir, filepath.Join(dir, "cc"), quiet) // neither a second start nor a missing download is a fault
	writeFile(t, database, "newer")
	linkCountryDatabase(dir, filepath.Join(dir, "cc"), quiet)
	if got := readFile(t, filepath.Join(dir, "cc", ".country.mmdb")); got != "mmdb" {
		t.Errorf("beside the lists after another download: %q, want the one that the lists were made from", got)
	}
}
