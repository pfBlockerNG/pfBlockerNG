// PHP's SQLite3 (the web UI's reports and its resets) writes the same stats databases as the decider, so their locks must
// exclude each other: a write transaction held on one side keeps the other side's writer out until it commits, in WAL (the
// databases' mode) and in the rollback journal a failed journal_mode PRAGMA leaves (#4355). A driver or build whose locks
// ignore C SQLite's fcntl locks (ncruces built with sqlite3_flock on Linux, or sqlite3_dotlk anywhere) lets both in.
package decider

import (
	"bufio"
	"database/sql"
	"io"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// phpLockScript takes the write lock with BEGIN IMMEDIATE and prints a verdict line. Holding it, it waits for stdin to close
// before it commits; told to try, it reports BUSY (SQLITE_BUSY), OK, or FAILED with any other error at once.
const phpLockScript = `
$db = new SQLite3($argv[1]);
$db->busyTimeout(0);
if (!@$db->exec('BEGIN IMMEDIATE')) { echo $db->lastErrorCode() === 5 ? "BUSY\n" : "FAILED " . $db->lastErrorMsg() . "\n"; exit(0); }
if (!$db->exec('INSERT INTO t VALUES (2)')) { echo "FAILED ", $db->lastErrorMsg(), "\n"; exit(1); }
if ($argv[2] === 'try') { $db->exec('ROLLBACK'); echo "OK\n"; exit(0); }
echo "HOLDING\n";
stream_get_contents(STDIN);
echo $db->exec('COMMIT') ? "COMMITTED\n" : "COMMIT FAILED " . $db->lastErrorMsg() . "\n";
`

// phpLock runs phpLockScript on path in mode "hold" or "try" and returns its stdin, its stdout lines and a wait for its exit.
func phpLock(t *testing.T, path, mode string) (io.WriteCloser, *bufio.Scanner, func()) {
	t.Helper()
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatalf("the PHP lock test needs php with the sqlite3 extension: %v", err)
	}
	cmd := exec.Command(php, "-r", phpLockScript, "--", path, mode)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// PHP's errors and notices share the verdict lines, so a failed check shows them as what PHP printed.
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Process.Kill(); cmd.Wait() })
	return stdin, bufio.NewScanner(stdout), func() {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("php %s: %v", mode, err)
		}
	}
}

func phpLine(t *testing.T, out *bufio.Scanner, want string) {
	t.Helper()
	if !out.Scan() {
		t.Fatalf("php printed nothing, want %q (%v)", want, out.Err())
	}
	if got := out.Text(); got != want {
		t.Fatalf("php printed %q, want %q", got, want)
	}
}

// lockTestDb is a stats database in the given journal mode, opened through the decider's driver with no busy wait, so a
// lock held elsewhere shows as "database is locked" at once.
func lockTestDb(t *testing.T, mode string) (string, *sql.Conn) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pfb_py_dnsbl.sqlite")
	db, err := sql.Open(sqliteDriver, "file:"+(&url.URL{Path: path}).EscapedPath()+"?_pragma=busy_timeout(0)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	c, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var got string
	if err := c.QueryRowContext(t.Context(), "PRAGMA journal_mode="+mode).Scan(&got); err != nil || got != mode {
		t.Fatalf("journal_mode=%s: got %q, %v", mode, got, err)
	}
	if _, err := c.ExecContext(t.Context(), "CREATE TABLE t (x INTEGER)"); err != nil {
		t.Fatal(err)
	}
	return path, c
}

func TestSqliteWriterWaitsOutPhpsWriteTransaction(t *testing.T) {
	for _, mode := range []string{"wal", "delete"} {
		t.Run(mode, func(t *testing.T) {
			path, c := lockTestDb(t, mode)
			// Given PHP holds a write transaction
			stdin, out, wait := phpLock(t, path, "hold")
			phpLine(t, out, "HOLDING")
			// When the decider's connection starts a write, then it is locked out
			if _, err := c.ExecContext(t.Context(), "BEGIN IMMEDIATE"); err == nil || !strings.Contains(err.Error(), "database is locked") {
				t.Fatalf("BEGIN IMMEDIATE while PHP holds the write lock: got %v, want \"database is locked\"", err)
			}
			// and once PHP commits, the decider writes and sees PHP's row
			stdin.Close()
			phpLine(t, out, "COMMITTED")
			wait()
			if _, err := c.ExecContext(t.Context(), "INSERT INTO t VALUES (1)"); err != nil {
				t.Fatalf("write after PHP committed: %v", err)
			}
			var n int
			if err := c.QueryRowContext(t.Context(), "SELECT count(*) FROM t").Scan(&n); err != nil || n != 2 {
				t.Fatalf("rows after both writes = %d (%v), want 2", n, err)
			}
		})
	}
}

func TestSqlitePhpWaitsOutTheWritersTransaction(t *testing.T) {
	for _, mode := range []string{"wal", "delete"} {
		t.Run(mode, func(t *testing.T) {
			path, c := lockTestDb(t, mode)
			// Given the decider's connection holds a write transaction
			if _, err := c.ExecContext(t.Context(), "BEGIN IMMEDIATE"); err != nil {
				t.Fatal(err)
			}
			if _, err := c.ExecContext(t.Context(), "INSERT INTO t VALUES (1)"); err != nil {
				t.Fatal(err)
			}
			// When PHP starts a write, then it is locked out
			_, out, wait := phpLock(t, path, "try")
			phpLine(t, out, "BUSY")
			wait()
			// and once the decider commits, PHP's write goes through
			if _, err := c.ExecContext(t.Context(), "COMMIT"); err != nil {
				t.Fatal(err)
			}
			_, out, wait = phpLock(t, path, "try")
			phpLine(t, out, "OK")
			wait()
		})
	}
}
