package decider

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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
