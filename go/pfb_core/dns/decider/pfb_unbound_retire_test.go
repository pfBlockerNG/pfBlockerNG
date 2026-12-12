// Tests of what a module that is closing no longer does (#3791 step A): deinit retires it before it stops anything, so a
// reload that outlives the bounded stop of its watcher publishes, writes and opens nothing, and the stop does not wait on a
// write that never returns.
package decider

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// releaseFifo opens fifo for reading without blocking, so that a writer stuck in its open goes on; it is closed when the
// test ends.
func releaseFifo(t *testing.T, fifo string) {
	t.Helper()
	fd, err := syscall.Open(fifo, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
}

// chModule is a module serving with python_enable on, whose control timers a test fires.
func chModule(t *testing.T) *pfbUnbound {
	t.Helper()
	m := modMust(t, modIniDir(t, "[MAIN]\npython_enable = true\n"))
	opInstall(t, m, func(s *pfbSettings) { opEnable(s) }, nil)
	m.afterFunc = (&ctlTimers{}).afterFunc
	return m
}

// The control publishers do nothing once the module is closed: a command applied by hand, a timer that expires and a
// bypass that lapses leave the snapshot as it was, and start no timer.
func TestControlPublishersDoNothingOnceTheModuleIsClosed(t *testing.T) {
	m := chModule(t)
	timers := &ctlTimers{}
	m.afterFunc = timers.afterFunc
	m.deinit()
	before := m.snapshot.Load()

	if applied, msg := m.pfbApplyControlCommand([]string{"python_control", "disable", "30"}); applied || msg != "" {
		t.Errorf("a command in a closed module = (%v, %q), want it refused", applied, msg)
	}
	if got := len(timers.all()); got != 0 {
		t.Errorf("a closed module started %d timers", got)
	}
	m.controlSleep(time.Time{})
	m.controlAddbypass("192.0.2.9", time.Time{})
	if m.snapshot.Load() != before {
		t.Errorf("a closed module published a snapshot")
	}
}

// Recovery removes the corrupt file and its sidecars only while it holds the database lock, with the closed check made
// under it, so that Close cannot interleave between the check and the removal.
func TestRecoveryRemovesTheCorruptDatabaseOnlyWhileHoldingTheDatabaseLock(t *testing.T) {
	r := newSqlRig(t, "", nil)
	dropDbConnections(r.m)
	path := r.path(dbResolver)
	if err := os.WriteFile(path, []byte("this is not a database"), 0o644); err != nil {
		t.Fatal(err)
	}
	var removed, heldWhileRemoving int
	previous := removeStale
	t.Cleanup(func() { removeStale = previous })
	removeStale = func(name string) error {
		removed++
		if r.m.dbMu.TryLock() {
			r.m.dbMu.Unlock()
		} else {
			heldWhileRemoving++
		}
		return previous(name)
	}
	if !r.m.validateDbWithRecovery(dbResolver) {
		t.Fatalf("a corrupt database was not recovered:\n%s", r.log)
	}
	if removed == 0 || heldWhileRemoving != removed {
		t.Errorf("recovery removed %d files, %d of them with the database lock held, want all", removed, heldWhileRemoving)
	}
}

// Between the start of deinit and the close of the databases (the wait on the watchers) a late publisher still finds
// them open, and must not open one again: neither a read of the group epochs nor the open of the statistics database
// reopens it.
func TestAModuleThatIsClosingDoesNotReopenItsStatisticsDatabase(t *testing.T) {
	r := newSqlRig(t, "idn_mode = on\n", nil)
	m := r.m
	if !m.sqlite3DnsblCon.Load() {
		t.Fatal("the rig's statistics database is not open")
	}
	connections := func() int {
		m.dbMu.Lock()
		defer m.dbMu.Unlock()
		return len(m.dbConns)
	}
	dropDbConnections(m)
	m.retired.Store(true)

	if epochs := m.dbGroupEpochs(true, newSnapshot()); len(epochs) != 0 || connections() != 0 {
		t.Errorf("a read of the group epochs in a closing module = %v with %d connections, want none", epochs, connections())
	}
	m.sqlite3DnsblCon.Store(false)
	m.openDnsblStatsDb(true)
	if connections() != 0 || m.sqlite3DnsblCon.Load() {
		t.Errorf("the statistics database was opened in a closing module: %d connections, open flag %v", connections(), m.sqlite3DnsblCon.Load())
	}
}

// Once the databases are closed nothing opens them again, and a closed database is not taken for a corrupt one: a use
// fails at once (no retry, no log line), the client authority is not read through a new connection, and recovery removes
// nothing.
func TestAClosedModuleOpensNoDatabaseAndRecoversNone(t *testing.T) {
	r := newSqlRig(t, "idn_mode = on\n", nil)
	m := r.m
	m.closeDb()
	r.log.Reset()

	if m.dbValidate(dbDnsbl) {
		t.Errorf("a use of a closed database succeeded")
	}
	if got := r.sleeps.Load(); got != 0 || r.log.Len() != 0 {
		t.Errorf("a use of a closed database retried %d times and logged %q, want it to fail at once and quietly", got, r.log.String())
	}

	m.pfb.metricsClientIp = true
	m.sqlite3ResolverCon.Store(true)
	m.sqlite3DnsblCon.Store(true)
	m.dbCapturePrivacyEpochs()
	m.dbMu.Lock()
	connections := len(m.dbConns)
	m.dbMu.Unlock()
	if connections != 0 {
		t.Errorf("the client authority was read through %d new connections after close", connections)
	}

	if m.validateDbWithRecovery(dbDnsbl) {
		t.Errorf("recovery of a closed database succeeded")
	}
	if _, err := os.Stat(r.path(dbDnsbl)); err != nil {
		t.Errorf("recovery removed the database of a closed module: %v", err)
	}
}
