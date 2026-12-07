package main

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"
)

// Scenario (#4449): every table of one database is read in one snapshot. Given a writer that commits between two reads, the
// second read still sees the database as the first read did, so an aggregate and its details always agree.
func TestStatsReadsOneSnapshotAcrossACommit(t *testing.T) {
	_, s := statsHost(t, true)
	statsDB(t, s.resolver, "PRAGMA journal_mode=WAL")
	var before, after any
	if _, err := statsTx(context.Background(), s.resolver, "ro", func(c *sql.Conn) error {
		if err := c.QueryRowContext(context.Background(), "SELECT queries FROM resolver").Scan(&before); err != nil {
			return err
		}
		statsDB(t, s.resolver, "UPDATE resolver SET queries = 20", "UPDATE dns_metric_queries SET count = 13")
		return c.QueryRowContext(context.Background(), "SELECT count FROM dns_metric_queries").Scan(&after)
	}); err != nil {
		t.Fatal(err)
	}
	if before != int64(2) || after != int64(9) {
		t.Errorf("one snapshot read queries %v and count %v, want 2 and 9", before, after)
	}
	if got := statsDB(t, s.resolver, "SELECT count FROM dns_metric_queries"); got != int64(13) {
		t.Errorf("the writer's commit: count = %v, want 13", got)
	}
}

// Scenario (#4449): a read never writes. Given a statement that would change the database, the read fails, the database is as it
// was, and no lock is left behind.
func TestStatsReadsNeverWrite(t *testing.T) {
	_, s := statsHost(t, true)
	if _, err := statsTx(context.Background(), s.resolver, "ro", func(c *sql.Conn) error {
		_, err := c.ExecContext(context.Background(), "UPDATE resolver SET queries = 99")
		return err
	}); err == nil {
		t.Error("a write inside a read succeeded")
	}
	if got := statsDB(t, s.resolver, "SELECT queries FROM resolver WHERE row = 0"); got != int64(2) {
		t.Errorf("queries = %v after a refused write, want 2", got)
	}
	statsDB(t, s.resolver, "BEGIN EXCLUSIVE", "ROLLBACK")
}

// Scenario (#4449): the decider holds its write lock briefly. Given a writer holding the database for 700 ms, a read waits for
// it and answers, never reporting the statistics unavailable.
func TestStatsReadsWaitForTheWriter(t *testing.T) {
	h, s := statsHost(t, true)
	db, err := sql.Open("sqlite3", "file:"+s.dnsbl)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	released := time.AfterFunc(700*time.Millisecond, func() { _, _ = c.ExecContext(context.Background(), "COMMIT") })
	defer released.Stop()
	if r := h.post("/v1/GetDNSBLStats", `{}`); r.status != 200 {
		t.Errorf("GetDNSBLStats while the writer held the lock = %d %s, want 200", r.status, r.body)
	}
}

// Scenario (#4449): a file that is not a database is unavailable, and only that database's statistics are.
func TestStatsOfAFileThatIsNoDatabaseAreUnavailable(t *testing.T) {
	h, s := statsHost(t, true)
	if err := os.WriteFile(s.resolver, []byte("not a sqlite database not a sqlite database not a sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantError(t, h.post("/v1/GetResolverStats", `{}`), 503, codeUnavailable)
	if r := h.post("/v1/GetDNSBLStats", `{}`); r.status != 200 {
		t.Errorf("GetDNSBLStats = %d %s, want 200: the other database is independent", r.status, r.body)
	}
}
