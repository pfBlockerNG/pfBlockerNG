package main

import (
	"os"
	"path/filepath"
	"testing"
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

// Issue #4450: Core's GeoIP left the shared /usr/local/share/GeoIP for its own folder. At start Core moves what an earlier
// install kept there (--geoip-from): its downloads, the country folder (a link to the generation published last) and its
// generations, so an upgraded box keeps its GeoIP lists without a download. What is not Core's stays where it is.
func TestCoreMovesItsGeoIPFromTheOldShare(t *testing.T) {
	from, dir := t.TempDir(), filepath.Join(t.TempDir(), "pfb_core", "geoip")
	gen := ".cc.123.0a1b2c3d"
	writeFile(t, filepath.Join(from, "GeoLite2-Country.mmdb"), "mmdb")
	writeFile(t, filepath.Join(from, "GeoLite2-Country-Blocks-IPv4.csv"), "blocks")
	writeFile(t, filepath.Join(from, "asn.mmdb"), "asn mmdb")
	writeFile(t, filepath.Join(from, "asn.csv"), "asn csv")
	writeFile(t, filepath.Join(from, gen, "US_v4.txt"), "1.2.3.0/24\n")
	if err := os.Symlink(gen, filepath.Join(from, "cc")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(from, "other.dat"), "another package's")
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
	for _, name := range []string{"GeoLite2-Country.mmdb", "GeoLite2-Country-Blocks-IPv4.csv", "asn.mmdb", "asn.csv", "cc", gen} {
		if _, err := os.Lstat(filepath.Join(from, name)); !os.IsNotExist(err) {
			t.Errorf("the old %s is still there after the move: %v", name, err)
		}
	}
	if got := readFile(t, filepath.Join(from, "other.dat")); got != "another package's" {
		t.Errorf("a file that is not Core's left the old share: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "other.dat")); !os.IsNotExist(err) {
		t.Error("a file that is not Core's was moved into Core's share")
	}
}

// What Core already has in its own share is kept, and a link is moved only as the country folder's link to a generation
// beside it: a download that is a link, or a country folder that points elsewhere, stays where it is.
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

	moveGeoIP(from, dir, t.Logf)

	if got := readFile(t, filepath.Join(dir, "GeoLite2-Country.mmdb")); got != "Core's own" {
		t.Errorf("Core's own mmdb = %q, want it kept", got)
	}
	for _, name := range []string{"asn.mmdb", "cc"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("the link %s was moved into Core's share", name)
		}
	}
	if got := readFile(t, secret); got != "not GeoIP" {
		t.Errorf("a link's target = %q, want it unchanged", got)
	}
}

// Issue #4450: Core's ASN table is Core's own file. When it has none, Core starts from the table the package ships
// (--asn-table-seed), which stays the package's; a table Core already has is kept, and a seed that is a link is not read.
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

// Review of #4450: the old share holds the downloader's archive layout (extras_geoip.go mergeIntoDir): a hidden link per
// archive to its generation, and one link per member through it, a member that is not named as Core's included. Those all
// move and resolve in Core's share. Other software's GeoIP (another GeoLite2 edition) and an admin's link to the country
// folder are not Core's, and stay.
func TestCoreMovesItsArchiveLayoutAndLeavesOtherGeoIP(t *testing.T) {
	from, dir := t.TempDir(), filepath.Join(t.TempDir(), "geoip")
	archive, gen := ".GeoLite2-Country.tar.gz", "..GeoLite2-Country.tar.gz.123.0a1b2c3d"
	writeFile(t, filepath.Join(from, gen, "GeoLite2-Country.mmdb"), "mmdb")
	writeFile(t, filepath.Join(from, gen, "LICENSE.txt"), "license")
	writeFile(t, filepath.Join(from, "."+archive+".lock"), "")
	writeFile(t, filepath.Join(from, ".cc.123.0a1b2c3d", "US_v4.txt"), "1.2.3.0/24\n")
	writeFile(t, filepath.Join(from, "GeoLite2-City.mmdb"), "geoipupdate's")
	writeFile(t, filepath.Join(from, ".other", "README.txt"), "another archive")
	for link, to := range map[string]string{archive: gen, "GeoLite2-Country.mmdb": archive + "/GeoLite2-Country.mmdb",
		"LICENSE.txt": archive + "/LICENSE.txt", "cc": ".cc.123.0a1b2c3d", "local-country-lists": "cc",
		"README.txt": ".other/README.txt"} {
		if err := os.Symlink(to, filepath.Join(from, link)); err != nil {
			t.Fatal(err)
		}
	}

	moveGeoIP(from, dir, t.Logf)

	for name, want := range map[string]string{"GeoLite2-Country.mmdb": "mmdb", "LICENSE.txt": "license", "cc/US_v4.txt": "1.2.3.0/24\n"} {
		if got := readFile(t, filepath.Join(dir, name)); got != want {
			t.Errorf("Core's %s = %q, want %q", name, got, want)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "."+archive+".lock")); err != nil {
		t.Errorf("the archive's lock did not move: %v", err)
	}
	for _, name := range []string{"GeoLite2-City.mmdb", "local-country-lists", "README.txt", ".other"} {
		if _, err := os.Lstat(filepath.Join(from, name)); err != nil {
			t.Errorf("%s is not Core's, and left the old share: %v", name, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s is not Core's, and was moved into Core's share", name)
		}
	}
}
