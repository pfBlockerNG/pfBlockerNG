package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #4450, the owner's layout (issuecomment-7585929159): /var/db/pfblockerng stays root's, for the settings snapshots
// the released packages restore from it, and Core's data moves into a subfolder of it. At start Core moves what 4.0, the one
// upgrade source, kept there (--db-from) into --db-dir: every folder (its lists, its resource store, a category provider's
// folder) and its own files at the top. Root's files stay: the settings snapshots, the driver's files 4.0 kept there, and any
// file Core does not know. A link never moves, and an entry the subfolder already holds is kept.
func TestCoreMovesItsDataIntoItsSubfolder(t *testing.T) {
	from := t.TempDir()
	dir := filepath.Join(from, "core")
	cores := map[string]string{
		"deny/pfB_PRI1_v4.txt": "1.2.3.4\n", "original/PRI1.orig": "orig", "dnsbl/Ads.txt": "ads", "match/generated/x.txt": "m",
		"store/res/blob": "blob", "ut1/adult/domains": "d", "masterfile": "mf", "mastercat": "mc", "DNSBLIP_v4.txt": "ip4",
		"DNSBLIP_v6.txt": "ip6", "ip_lists.xxhash128": "hash", "top-1m.csv": "top", "top-1m.csv.zip.orig": "zip",
		"pfbalexawhitelist.txt": "allow", "geoip.update": "", "ut1.update": "", "pfb_py_dnsbl.sqlite": "db",
		"pfb_py_dnsbl.sqlite-wal": "wal", "pfb_py_resolver.sqlite": "res", "pfb_py_resolver.sqlite-shm": "shm",
	}
	roots := map[string]string{
		"settings-4.0.xml": "4.0", "settings-3.3.xml": "3.3", ".settings-a1b2": "temp", "pfb_due_ledger.json": "{}",
		"pfb_feed_pass.lock": "", "notes.txt": "someone's",
	}
	for name, content := range cores {
		writeFile(t, filepath.Join(from, name), content)
	}
	for name, content := range roots {
		writeFile(t, filepath.Join(from, name), content)
	}
	elsewhere := t.TempDir()
	writeFile(t, filepath.Join(elsewhere, "root.txt"), "root's")
	for _, name := range []string{"linked", "DNSBLIP_v4.link"} {
		if err := os.Symlink(elsewhere, filepath.Join(from, name)); err != nil {
			t.Fatal(err)
		}
	}
	// a list folder the subfolder already holds: Core's own, kept over 4.0's
	writeFile(t, filepath.Join(dir, "permit", "now.txt"), "now")
	writeFile(t, filepath.Join(from, "permit", "then.txt"), "then")

	moveCoreDB(from, dir, t.Logf)

	for name, want := range cores {
		if got := readFile(t, filepath.Join(dir, name)); got != want {
			t.Errorf("Core's %s = %q, want %q", name, got, want)
		}
		top, _, _ := strings.Cut(name, "/")
		if _, err := os.Lstat(filepath.Join(from, top)); !os.IsNotExist(err) {
			t.Errorf("the old %s is still there after the move: %v", top, err)
		}
	}
	for name, want := range roots {
		if got := readFile(t, filepath.Join(from, name)); got != want {
			t.Errorf("root's %s = %q, want it kept at the top", name, got)
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("root's %s was moved into Core's folder", name)
		}
	}
	for _, name := range []string{"linked", "DNSBLIP_v4.link"} {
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
	if got := readFile(t, filepath.Join(dir, "permit", "now.txt")); got != "now" {
		t.Errorf("Core's permit folder = %q, want the one it holds", got)
	}
	if got := readFile(t, filepath.Join(from, "permit", "then.txt")); got != "then" {
		t.Errorf("4.0's permit folder = %q, want it left where it was", got)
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
