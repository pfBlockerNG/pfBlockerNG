package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// statsFolders are a Core's database folder and the folder a 4.0 install kept the statistics in, both made.
func statsFolders(t *testing.T, dir string) (db, old string) {
	t.Helper()
	db, old = filepath.Join(dir, "db"), filepath.Join(dir, "unbound")
	for _, d := range []string{db, old} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return db, old
}

// statsCounters is the DNSBL_Ads counter and the Resolver's total the Core serves, -1 for one it does not report.
func statsCounters(t *testing.T, c *runningCore) (dnsbl, resolver int64) {
	t.Helper()
	dnsbl, resolver = -1, -1
	var d dnsblStats
	if r := c.post("GetDNSBLStats", `{}`); r.status != 200 || json.Unmarshal(r.body, &d) != nil {
		t.Fatalf("GetDNSBLStats = %d %s, want 200", r.status, r.body)
	}
	for _, g := range d.Groups {
		if g["groupname"] == "DNSBL_Ads" {
			dnsbl = int64(g["counter"].(float64))
		}
	}
	var r resolverStats
	if got := c.post("GetResolverStats", `{}`); got.status != 200 || json.Unmarshal(got.body, &r) != nil {
		t.Fatalf("GetResolverStats = %d %s, want 200", got.status, got.body)
	}
	if len(r.Resolver) == 1 {
		resolver = int64(r.Resolver[0]["totalqueries"].(float64))
	}
	return dnsbl, resolver
}

// Scenario (#4449): the statistics are Core's own files, in its database folder. Given databases in --db-dir, Core serves them.
func TestCoreServesTheStatisticsOfItsDatabaseFolder(t *testing.T) {
	dir := scratchDir(t)
	db, _ := statsFolders(t, dir)
	statsDB(t, filepath.Join(db, "pfb_py_dnsbl.sqlite"), statsSchema["dnsbl"]...)
	statsDB(t, filepath.Join(db, "pfb_py_resolver.sqlite"), statsSchema["resolver"]...)

	c := startCore(t, dir, "--db-dir", db)

	if dnsbl, resolver := statsCounters(t, c); dnsbl != 7 || resolver != 40 {
		t.Errorf("served counters = (%d, %d), want (7, 40): the databases of --db-dir", dnsbl, resolver)
	}
}

// Scenario (#4449): an upgrade from 4.0. Given the statistics a 4.0 install kept in /var/unbound (--dns-stats-from), rows still in
// the DNSBL database's write-ahead log included, when Core starts with a database folder that has none, then they move into it
// with their counters, and the old folder keeps no copy.
func TestCoreMovesThe40StatisticsIntoItsFolderWithTheirCounters(t *testing.T) {
	dir := scratchDir(t)
	db, old := statsFolders(t, dir)
	statsDB(t, filepath.Join(old, "pfb_py_resolver.sqlite"), statsSchema["resolver"]...)
	// A database whose last write is still in its -wal file: the copy is taken while the writer holds it open.
	pendingWAL(t, 9, filepath.Join(old, "pfb_py_dnsbl.sqlite"), filepath.Join(old, "pfb_py_dnsbl.sqlite-wal"))

	c := startCore(t, dir, "--db-dir", db, "--dns-stats-from", old)

	if dnsbl, resolver := statsCounters(t, c); dnsbl != 9 || resolver != 40 {
		t.Errorf("served counters = (%d, %d), want (9, 40): the 4.0 counters, the write-ahead log's included", dnsbl, resolver)
	}
	for _, name := range []string{"pfb_py_dnsbl.sqlite", "pfb_py_resolver.sqlite"} {
		if _, err := os.Stat(filepath.Join(db, name)); err != nil {
			t.Errorf("%s is not in the database folder: %v", name, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(old, "pfb_py_*")); len(left) != 0 {
		t.Errorf("the old folder still holds %v, want nothing: the databases moved", left)
	}
}

// pendingWAL copies a DNSBL database whose DNSBL_Ads counter is set to counter only in its write-ahead log, taken while the
// writer holds it open, to db and its log to wal.
func pendingWAL(t *testing.T, counter int, db, wal string) {
	t.Helper()
	scratch := filepath.Join(t.TempDir(), "pfb_py_dnsbl.sqlite")
	statsDB(t, scratch, append(statsSchema["dnsbl"], "PRAGMA journal_mode=WAL")...)
	writer, err := sql.Open("sqlite3", "file:"+scratch+"?_pragma=wal_autocheckpoint(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Exec("UPDATE dnsbl SET counter = ? WHERE groupname = 'DNSBL_Ads'", counter); err != nil {
		t.Fatal(err)
	}
	for path, suffix := range map[string]string{db: "", wal: "-wal"} {
		body, err := os.ReadFile(scratch + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Scenario (#4449): Given a write-ahead log left in the database folder without its database (a move cut short, then the old
// log checkpointed away), when Core moves the 4.0 database in, then it serves that database's counters, not the stray log's.
func TestCoreMovesThe40StatisticsPastAStrayLogInItsFolder(t *testing.T) {
	dir := scratchDir(t)
	db, old := statsFolders(t, dir)
	statsDB(t, filepath.Join(old, "pfb_py_dnsbl.sqlite"), append(statsSchema["dnsbl"], "UPDATE dnsbl SET counter = 9")...)
	pendingWAL(t, 5, filepath.Join(t.TempDir(), "unused.sqlite"), filepath.Join(db, "pfb_py_dnsbl.sqlite-wal"))

	c := startCore(t, dir, "--db-dir", db, "--dns-stats-from", old)

	if dnsbl, _ := statsCounters(t, c); dnsbl != 9 {
		t.Errorf("served DNSBL_Ads counter = %d, want 9: the moved database's, not the stray log's", dnsbl)
	}
}

// Scenario (#4449): the move happens once. Given statistics in both folders, Core keeps its own and leaves the old ones alone.
func TestCoreKeepsTheStatisticsItHasOverOldOnes(t *testing.T) {
	dir := scratchDir(t)
	db, old := statsFolders(t, dir)
	for _, d := range []string{db, old} {
		statsDB(t, filepath.Join(d, "pfb_py_dnsbl.sqlite"), statsSchema["dnsbl"]...)
		statsDB(t, filepath.Join(d, "pfb_py_resolver.sqlite"), statsSchema["resolver"]...)
	}
	statsDB(t, filepath.Join(old, "pfb_py_dnsbl.sqlite"), "UPDATE dnsbl SET counter = 1000")
	statsDB(t, filepath.Join(old, "pfb_py_resolver.sqlite"), "UPDATE resolver SET totalqueries = 1000")

	c := startCore(t, dir, "--db-dir", db, "--dns-stats-from", old)

	if dnsbl, resolver := statsCounters(t, c); dnsbl != 7 || resolver != 40 {
		t.Errorf("served counters = (%d, %d), want (7, 40): the database folder's own", dnsbl, resolver)
	}
	for _, name := range []string{"pfb_py_dnsbl.sqlite", "pfb_py_resolver.sqlite"} {
		if _, err := os.Stat(filepath.Join(old, name)); err != nil {
			t.Errorf("the old %s is gone (%v), want it left alone", name, err)
		}
	}
}

// Scenario (#4449): the old folder is not Core's (Unbound's user can write it). Given a link there in a database's place, Core
// moves nothing: it would otherwise write through the link to whatever it names.
func TestCoreMovesNoLinkOutOfTheOldFolder(t *testing.T) {
	dir := scratchDir(t)
	db, old := statsFolders(t, dir)
	target := filepath.Join(t.TempDir(), "elsewhere.sqlite")
	statsDB(t, target, statsSchema["dnsbl"]...)
	if err := os.Symlink(target, filepath.Join(old, "pfb_py_dnsbl.sqlite")); err != nil {
		t.Fatal(err)
	}

	c := startCore(t, dir, "--db-dir", db, "--dns-stats-from", old)

	if _, err := os.Lstat(filepath.Join(db, "pfb_py_dnsbl.sqlite")); !os.IsNotExist(err) {
		t.Errorf("the database folder took the link (%v), want no DNSBL database there", err)
	}
	if dnsbl, _ := statsCounters(t, c); dnsbl != -1 {
		t.Errorf("served DNSBL_Ads counter = %d, want none: the linked database is not read", dnsbl)
	}
	if !strings.Contains(c.stderr.String(), "pfb_py_dnsbl.sqlite") {
		t.Errorf("Core's log names no refused database:\n%s", c.stderr.String())
	}
}

// Scenario (#4449): a RAM-disk /var comes up empty at boot, and the statistics start over, as they did in /var/unbound. Given an
// empty database folder, when pfB-DNS blocks a query, then the decider counts it into a database it created there, which Core
// serves.
func TestAnEmptyDatabaseFolderGetsTheDecidersDatabases(t *testing.T) {
	dir := scratchDir(t)
	db, _ := statsFolders(t, dir)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))

	h := startDNSCore(t, dir, nil, "--db-dir", db)
	if !h.blocked("blocked-a.example") {
		t.Fatalf("blocked-a.example was not blocked: %v", h.ask("blocked-a.example", dnsmessage.TypeA))
	}

	waitFor(t, func() bool { _, resolver := statsCounters(t, h.runningCore); return resolver > 0 })
	for _, name := range []string{"pfb_py_dnsbl.sqlite", "pfb_py_resolver.sqlite"} {
		if _, err := os.Stat(filepath.Join(db, name)); err != nil {
			t.Errorf("%s is not in the database folder: %v", name, err)
		}
	}
}
