package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Issue #4450, the owner's layout (issuecomment-7585929159): /var/db/pfblockerng stays root's, for the settings snapshots
// the released packages restore from it, and Core's data moves into a subfolder of it. At start Core moves what 4.0, the one
// upgrade source, kept there (--db-from) into --db-dir: every folder (its lists, its resource store, a category provider's
// folder) and its own files at the top. Root's files stay: the settings snapshots, the driver's files 4.0 kept there, and any
// file Core does not know. A link never moves, and an entry the subfolder already holds is kept. What only a nightly kept
// there stays too (nightly-to-nightly needs no migration): its IP lists' digest, and the DNS statistics 4.0 kept in
// /var/unbound (--dns-stats-from moves those), whose write-ahead log must never move apart from its database.
func TestCoreMovesItsDataIntoItsSubfolder(t *testing.T) {
	from := t.TempDir()
	dir := filepath.Join(from, "core")
	cores := map[string]string{
		"deny/pfB_PRI1_v4.txt": "1.2.3.4\n", "original/PRI1.orig": "orig", "dnsbl/Ads.txt": "ads", "match/generated/x.txt": "m",
		"store/res/blob": "blob", "ut1/adult/domains": "d", "masterfile": "mf", "DNSBLIP_v6.txt": "ip6", "top-1m.csv": "top",
		"pfbalexawhitelist.txt": "allow", "geoip.update": "", "asn.update": "", "top-1m.update": "", "ut1.tar.gz": "archive",
		"shallalist.tar": "archive", "ut1.tar": "archive", "shallalist.tar.gz": "archive",
		// the top-1m baseline with its digests, identity and validators, which Core's change detection reads together
		"top-1m.csv.zip": "raw", "top-1m.csv.zip.orig": "zip", "top-1m.csv.zip.xxhash128": "x", "top-1m.csv.zip.md5": "m5",
		"top-1m.csv.zip.source": "tranco", "top-1m.csv.zip.orig.etag": "e", "top-1m.csv.zip.orig.lastmod": "l",
	}
	stays := map[string]string{
		"settings-4.0.xml": "4.0", "settings-3.3.xml": "3.3", ".settings-a1b2": "temp", "pfb_due_ledger.json": "{}",
		"pfb_feed_pass.lock": "", "notes.txt": "someone's", "maintenance.update": "someone's", "ip_lists.xxhash128": "hash",
		"pfb_py_dnsbl.sqlite": "db then", "pfb_py_dnsbl.sqlite-wal": "wal", "pfb_py_resolver.sqlite": "res",
		"DNSBLIP_v4.txt": "ip4 then", "masterfile.backup": "admin's", "backup-geoip.update": "admin's", "ut1.tar.gz.part": "partial",
	}
	for name, content := range cores {
		writeFile(t, filepath.Join(from, name), content)
	}
	for name, content := range stays {
		writeFile(t, filepath.Join(from, name), content)
	}
	// links, one named as a folder would be and one named as Core's file
	elsewhere := t.TempDir()
	writeFile(t, filepath.Join(elsewhere, "root.txt"), "root's")
	for _, name := range []string{"linked", "mastercat"} {
		if err := os.Symlink(elsewhere, filepath.Join(from, name)); err != nil {
			t.Fatal(err)
		}
	}
	// entries the subfolder already holds, Core's own, kept over 4.0's: a list folder, a file, and a database whose
	// write-ahead log stays with the old one
	writeFile(t, filepath.Join(dir, "permit", "now.txt"), "now")
	writeFile(t, filepath.Join(from, "permit", "then.txt"), "then")
	writeFile(t, filepath.Join(dir, "DNSBLIP_v4.txt"), "ip4 now")
	writeFile(t, filepath.Join(dir, "pfb_py_dnsbl.sqlite"), "db now")

	moveCoreDB(from, dir, func(format string, args ...any) { t.Errorf("logged: "+format, args...) })

	for name, want := range cores {
		if got := readFile(t, filepath.Join(dir, name)); got != want {
			t.Errorf("Core's %s = %q, want %q", name, got, want)
		}
		top, _, _ := strings.Cut(name, "/")
		if _, err := os.Lstat(filepath.Join(from, top)); !os.IsNotExist(err) {
			t.Errorf("the old %s is still there after the move: %v", top, err)
		}
	}
	for name, want := range stays {
		if got := readFile(t, filepath.Join(from, name)); got != want {
			t.Errorf("%s = %q, want it kept at the top", name, got)
		}
	}
	for name, want := range map[string]string{"DNSBLIP_v4.txt": "ip4 now", "pfb_py_dnsbl.sqlite": "db now", "permit/now.txt": "now"} {
		if got := readFile(t, filepath.Join(dir, name)); got != want {
			t.Errorf("Core's %s = %q, want the one it holds", name, got)
		}
	}
	for _, name := range []string{"settings-4.0.xml", "maintenance.update", "pfb_py_dnsbl.sqlite-wal", "ip_lists.xxhash128",
		"permit/then.txt"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s was moved into Core's folder", name)
		}
	}
	if got := readFile(t, filepath.Join(from, "permit", "then.txt")); got != "then" {
		t.Errorf("4.0's permit folder = %q, want it left where it was", got)
	}
	for _, name := range []string{"linked", "mastercat"} {
		if info, err := os.Lstat(filepath.Join(from, name)); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the link %s did not stay at the top: %v", name, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("the link %s was moved into Core's folder", name)
		}
	}
	if got := readFile(t, filepath.Join(elsewhere, "root.txt")); got != "root's" {
		t.Errorf("the file behind the link = %q", got)
	}
}

// Core moves its data at start, before an Update, the SPOA lists or pfB-DNS's statistics read it.
func TestCoreStartsWithTheDataOfTheOldFolder(t *testing.T) {
	dir := scratchDir(t)
	old := filepath.Join(dir, "pfblockerng")
	db := filepath.Join(old, "core")
	writeFile(t, filepath.Join(old, "deny", "pfB_PRI1_v4.txt"), "1.2.3.4\n")
	writeFile(t, filepath.Join(old, "settings-4.0.xml"), "4.0")

	startCore(t, dir, "--db-dir", db, "--db-from", old)

	if got := readFile(t, filepath.Join(db, "deny", "pfB_PRI1_v4.txt")); got != "1.2.3.4\n" {
		t.Errorf("Core's deny list = %q", got)
	}
	if got := readFile(t, filepath.Join(old, "settings-4.0.xml")); got != "4.0" {
		t.Errorf("root's snapshot = %q, want it kept at the top", got)
	}
}

// The top-1m list and its baseline move as one: change detection trusts the baseline's digest and validators for the list
// beside them, so a list the subfolder already holds keeps only its own baseline, never 4.0's. A category provider's
// archive is Core's by its name (ut1, shallalist); an admin's own archive at the top is root's and stays.
func TestCoreKeepsTheTop1mBaselineWithItsList(t *testing.T) {
	from := t.TempDir()
	dir := filepath.Join(from, "core")
	writeFile(t, filepath.Join(dir, "top-1m.csv"), "now")
	baseline := []string{"top-1m.csv", "top-1m.csv.zip", "top-1m.csv.zip.orig", "top-1m.csv.zip.xxhash128",
		"top-1m.csv.zip.md5", "top-1m.csv.zip.source", "top-1m.csv.zip.orig.etag", "top-1m.csv.zip.orig.lastmod"}
	for _, name := range baseline {
		writeFile(t, filepath.Join(from, name), "then")
	}
	writeFile(t, filepath.Join(from, "mylist.tar.gz"), "admin's")
	writeFile(t, filepath.Join(from, "ut1.tar.gz"), "ut1")
	writeFile(t, filepath.Join(from, "top-1m.update"), "") // the allowlist's rebuild marker is no part of the baseline

	moveCoreDB(from, dir, func(format string, args ...any) { t.Errorf("logged: "+format, args...) })

	if got := readFile(t, filepath.Join(dir, "top-1m.csv")); got != "now" {
		t.Errorf("Core's top-1m list = %q, want the one it holds", got)
	}
	for _, name := range baseline {
		if _, err := os.Lstat(filepath.Join(dir, name)); name != "top-1m.csv" && !os.IsNotExist(err) {
			t.Errorf("4.0's %s was moved beside the list Core holds", name)
		}
		if got := readFile(t, filepath.Join(from, name)); got != "then" {
			t.Errorf("4.0's %s = %q, want it left at the top", name, got)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "top-1m.update")); err != nil {
		t.Errorf("the top-1m marker did not move: %v", err)
	}
	if got := readFile(t, filepath.Join(from, "mylist.tar.gz")); got != "admin's" {
		t.Errorf("the admin's archive = %q, want it kept at the top", got)
	}
	if got := readFile(t, filepath.Join(dir, "ut1.tar.gz")); got != "ut1" {
		t.Errorf("ut1's archive = %q, want it moved", got)
	}
}

// Core's folder is a path, never a pattern: a list Core holds under a folder whose name has a pattern's characters keeps 4.0's
// baseline away from it.
func TestCoreReadsItsFolderNameLiterally(t *testing.T) {
	from := filepath.Join(t.TempDir(), "db[1]")
	dir := filepath.Join(from, "core")
	writeFile(t, filepath.Join(dir, "top-1m.csv"), "now")
	writeFile(t, filepath.Join(from, "top-1m.csv.zip.orig"), "then")

	moveCoreDB(from, dir, func(format string, args ...any) { t.Errorf("logged: "+format, args...) })

	if _, err := os.Lstat(filepath.Join(dir, "top-1m.csv.zip.orig")); !os.IsNotExist(err) {
		t.Errorf("4.0's baseline was moved beside the list Core holds under %s", dir)
	}
}

// Any part of the top-1m baseline Core holds holds back 4.0's whole list: a list beside another baseline is never trusted.
func TestCoreKeepsTheTop1mListAwayFromABaselineItHolds(t *testing.T) {
	from := t.TempDir()
	dir := filepath.Join(from, "core")
	writeFile(t, filepath.Join(dir, "top-1m.csv.zip.md5"), "now")
	writeFile(t, filepath.Join(from, "top-1m.csv"), "then")

	moveCoreDB(from, dir, func(format string, args ...any) { t.Errorf("logged: "+format, args...) })

	if got := readFile(t, filepath.Join(from, "top-1m.csv")); got != "then" {
		t.Errorf("4.0's top-1m list = %q, want it left at the top", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "top-1m.csv")); !os.IsNotExist(err) {
		t.Errorf("4.0's top-1m list was moved beside the baseline Core holds")
	}
}

// Core makes its folder readable by all and writable by root only, whatever the umask lets through.
func TestCoreMakesItsFolderWritableByItsOwnerOnly(t *testing.T) {
	from := t.TempDir()
	dir := filepath.Join(from, "core")
	writeFile(t, filepath.Join(from, "masterfile"), "mf")
	defer syscall.Umask(syscall.Umask(0))

	moveCoreDB(from, dir, func(format string, args ...any) { t.Errorf("logged: "+format, args...) })

	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("Core's folder = %v, %v; want mode 0755", info, err)
	}
}
