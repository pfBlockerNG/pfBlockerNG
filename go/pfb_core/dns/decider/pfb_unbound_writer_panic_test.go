package decider

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
)

// Scenario (#4986): the statistics whose write panics are lost, and the ones after them are counted.
func TestTheStatisticsGoOnAfterAPanic(t *testing.T) {
	r := newSqlRig(t, "", nil)
	queue := make(chan dbTask, 2)
	w := newDbWorker(r.m, queue)
	sqlExec(t, r.path(dbResolver), "CREATE TRIGGER reject BEFORE INSERT ON dns_metric_queries BEGIN SELECT RAISE(ABORT, 'rejected'); END")
	sleep := dbRetrySleep
	t.Cleanup(func() { dbRetrySleep = sleep })
	dbRetrySleep = func(time.Duration) { panic("boom") }
	step := 0
	w.get = func() (dbTask, bool) {
		step++
		switch step {
		case 1:
			return dbTask{event: resolverEvent("A", "UDP")}, true
		case 2: // the write of this idle interval panics
			return dbTask{}, false
		case 3:
			sqlExec(t, r.path(dbResolver), "DROP TRIGGER reject")
			return dbTask{event: resolverEvent("AAAA", "UDP")}, true
		}
		return dbTask{stop: true}, true
	}
	w.run()
	if got := sqlRows(t, r.path(dbResolver), "dns_metric_queries", "qtype, transport, count"); got != "AAAA UDP 1" {
		t.Errorf("dns_metric_queries = %q, want the query after the panic", got)
	}
}

// Scenario (#4986): a write that panics is no reason to write at each query: the next one waits for the interval.
func TestAStatisticsWriteThatPanicsWaitsForTheNextInterval(t *testing.T) {
	r := newSqlRig(t, "", nil)
	w := newDbWorker(r.m, make(chan dbTask, 1))
	sqlExec(t, r.path(dbResolver), "CREATE TRIGGER reject BEFORE INSERT ON dns_metric_queries BEGIN SELECT RAISE(ABORT, 'rejected'); END")
	writes := 0
	dbRetrySleep = func(time.Duration) { writes++; panic("boom") } // the rig puts it back
	clock := time.Unix(1000, 0)
	w.now = func() time.Time { return clock }
	step := 0
	w.get = func() (dbTask, bool) {
		if step++; step == 1 {
			clock = clock.Add(dbFlushInterval)
		}
		if step > 3 {
			if writes != 1 {
				t.Errorf("%d writes for the queries of one interval, want 1", writes)
			}
			return dbTask{stop: true}, true
		}
		return dbTask{event: resolverEvent("A", "UDP")}, true
	}
	w.run()
}

// Scenario (#4986): a write that panics in its transaction does not keep the database locked.
func TestADatabaseWhoseWritePanicsIsNotLocked(t *testing.T) {
	r := newSqlRig(t, "", nil)
	err := contain.Err(func() error {
		r.m.dbRun(dbResolver, func(ctx context.Context, c *sql.Conn) error {
			if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				t.Error(err)
			}
			panic("boom")
		})
		return nil
	})
	if err == nil {
		t.Fatal("the write did not panic")
	}
	sqlExec(t, r.path(dbResolver), "UPDATE resolver SET queries = 7")
}

// Scenario (#4986): a row whose write panics is lost, and the next one is written.
func TestTheRowsGoOnAfterAPanic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.log")
	p := newLogPipeline([]string{path}, 4)
	bad := true
	p.beforeWrite = func() {
		if bad {
			bad = false
			panic("boom")
		}
	}
	p.emit(path, "first")
	p.emit(path, "second")
	p.stop()
	if b, err := os.ReadFile(path); err != nil || string(b) != "second\n" {
		t.Errorf("the log holds %q (%v), want the second row", b, err)
	}
}
