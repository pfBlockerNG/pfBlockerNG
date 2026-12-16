package syslogport

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// socketPath is a socket path in a temporary directory, short because a socket path has a length limit.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfblog")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "log")
}

// listen stands in for syslogd.
func listen(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func next(t *testing.T, conn *net.UnixConn) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Minute)) // salvage watchdog only: a handled line is in the socket
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("STUCK/ENVIRONMENT: no datagram within a minute: %v", err)
	}
	return string(buf[:n])
}

func crowdSecAt(path string, level slog.Level, fallback io.Writer) *slog.Logger {
	h := CrowdSec(level, fallback)
	h.Socket = path
	return slog.New(h)
}

// The bouncer's log: facility daemon (3) with each level's own severity, tag pfb_crowdsec, and the level named in the text.
func TestTheCrowdSecLogSendsEachLevelAtItsSeverity(t *testing.T) {
	path := socketPath(t)
	conn := listen(t, path)
	var fallback bytes.Buffer
	log := crowdSecAt(path, slog.LevelDebug, &fallback)
	log.Debug("d")
	log.Info("i")
	log.Warn("w")
	log.Error("e")
	for _, want := range []struct{ pri, text string }{
		{"<31>", "level=debug msg=d"}, {"<30>", "level=info msg=i"}, {"<28>", "level=warning msg=w"}, {"<27>", "level=error msg=e"},
	} {
		if got := next(t, conn); !strings.HasPrefix(got, want.pri) || !strings.Contains(got, " pfb_crowdsec[") || !strings.HasSuffix(got, ": "+want.text+"\n") {
			t.Errorf("datagram = %q; want priority %s, tag pfb_crowdsec and text %q", got, want.pri, want.text)
		}
	}
	if fallback.Len() != 0 {
		t.Errorf("the fallback got %q; want nothing while syslog takes the lines", fallback.String())
	}
}

// rendered is a field's value that counts how often it is made text.
type rendered struct{ times *int }

func (r rendered) String() string { *r.times++; return "value" }

// Each level lets through its own lines and those above it; a line below it costs no text, and its setting changes at once.
func TestALineBelowTheLevelIsNeverMadeText(t *testing.T) {
	var level slog.LevelVar
	var out bytes.Buffer
	h := CrowdSec(&level, &out)
	h.Socket = socketPath(t) // no syslogd: the lines go to out
	log := slog.New(h)
	times := 0
	all := func() string {
		out.Reset()
		times = 0
		log.Debug("d {v}", "v", rendered{&times})
		log.Info("i {v}", "v", rendered{&times})
		log.Warn("w {v}", "v", rendered{&times})
		log.Error("e {v}", "v", rendered{&times})
		return out.String()
	}
	lines := []string{"level=debug msg=d value\n", "level=info msg=i value\n", "level=warning msg=w value\n", "level=error msg=e value\n"}
	for i, l := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
		level.Set(l)
		if got, want := all(), strings.Join(lines[i:], ""); got != want || times != len(lines)-i {
			t.Errorf("level %v: %q, %d values made text; want %q, %d", l, got, times, want, len(lines)-i)
		}
	}
}

// A field stands where the message names it, whatever its type, also when it was set up front; a value is never read for names,
// and its control characters cannot start another line. A line's own field stands before one set up front.
func TestTheTextNamesItsFieldsOnOneLine(t *testing.T) {
	var out bytes.Buffer
	log := crowdSecAt(socketPath(t), slog.LevelInfo, &out)
	log.With("table", "v4").Info("{table}: {n} in {every}, {err}, {table}", "n", 3, "every", 10*time.Second, "err", "{n}\nlevel=error msg=forged\x1b[2J\u009b")
	log.Info("{table} unset")
	log.With("table", "v4").Info("{table} of the line", "table", "v6")
	want := `level=info msg=v4: 3 in 10s, {n}\x0alevel=error msg=forged\x1b[2J\x9b, v4` + "\nlevel=info msg={table} unset\nlevel=info msg=v6 of the line\n"
	if out.String() != want {
		t.Errorf("got  %q\nwant %q", out.String(), want)
	}
}

// Syslog not up yet (pfSense's boot order) or gone (syslogd restarting): the line goes to the fallback, and the next one dials
// again, so syslog takes the lines once it is back.
func TestALineSyslogDoesNotTakeGoesToTheFallbackUntilSyslogIsBack(t *testing.T) {
	path := socketPath(t)
	var fallback bytes.Buffer
	log := crowdSecAt(path, slog.LevelInfo, &fallback)
	toFallback := func(text string) {
		t.Helper()
		fallback.Reset()
		log.Warn(text)
		if got, want := fallback.String(), "level=warning msg="+text+"\n"; got != want {
			t.Fatalf("the fallback got %q; want %q while syslog is down", got, want)
		}
	}
	toSyslog := func(conn *net.UnixConn, text string) {
		t.Helper()
		fallback.Reset()
		log.Warn(text)
		if fallback.Len() != 0 {
			t.Fatalf("the fallback got %q; want nothing while syslog is up", fallback.String())
		}
		if got := next(t, conn); !strings.HasPrefix(got, "<28>") || !strings.HasSuffix(got, "level=warning msg="+text+"\n") {
			t.Fatalf("datagram = %q; want the line %q", got, text)
		}
	}
	toFallback("before")
	conn := listen(t, path)
	toSyslog(conn, "up")
	_ = conn.Close()
	_ = os.Remove(path)
	toFallback("gone")
	toSyslog(listen(t, path), "back")
}

// Core logs from several goroutines at once: each line reaches syslog whole (the race detector watches the connection).
func TestLinesFromSeveralGoroutinesAllArrive(t *testing.T) {
	path := socketPath(t)
	conn := listen(t, path)
	var fallback bytes.Buffer
	log := crowdSecAt(path, slog.LevelInfo, &fallback)
	var wg sync.WaitGroup
	for n := range 8 {
		wg.Go(func() { log.Info("line {n}", "n", n) })
	}
	wg.Wait()
	got := map[string]bool{}
	for range 8 {
		_, text, _ := strings.Cut(next(t, conn), "msg=")
		got[text] = true
	}
	if len(got) != 8 || fallback.Len() != 0 {
		t.Errorf("syslog got %v and the fallback %q; want 8 different lines and nothing", got, fallback.String())
	}
}

// The security events' log (#4724) writes its fields as they come, whatever its message, quotes a value that would be read as more
// than one, and keeps the line one line and, for an interface, ASCII.
func TestASecurityEventIsItsFields(t *testing.T) {
	path := socketPath(t)
	conn := listen(t, path)
	h := SecurityEvents(func() bool { return true })
	h.Socket = path
	slog.New(h).Info("{act}", "act", "block", "n", 3, "eval", "a=\"b\"\r\nc", "empty", "", "listener_interface", "B\u00fc/\\\"\U0001f600")
	want := `<182>`
	got := next(t, conn)
	if text := `]: act=block n=3 eval="a=\"b\" c" empty= listener_interface="B\u00fc/\\\"\ud83d\ude00"` + "\n"; !strings.HasPrefix(got, want) ||
		!strings.Contains(got, " pfblockerng[") || !strings.HasSuffix(got, text) {
		t.Errorf("datagram = %q; want priority %s, tag pfblockerng and text %q", got, want, text)
	}
}

// While its toggle is off a security event is neither made text nor sent; the toggle counts at once.
func TestASecurityEventThatIsOffIsNeverMadeText(t *testing.T) {
	path := socketPath(t)
	conn := listen(t, path)
	on, times := false, 0
	h := SecurityEvents(func() bool { return on })
	h.Socket = path
	log := slog.New(h)
	log.Info("", "v", rendered{&times})
	if times != 0 {
		t.Errorf("%d values made text while the log is off", times)
	}
	on = true
	log.Info("", "v", rendered{&times})
	if got := next(t, conn); times != 1 || !strings.HasSuffix(got, "]: v=value\n") {
		t.Errorf("first datagram %q, %d values made text; want the line sent once it is on", got, times)
	}
}
