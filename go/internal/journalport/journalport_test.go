package journalport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/journalport/journaltest"
)

// at is the events' time, in a zone of its own.
var at = time.Date(2026, 7, 1, 14, 30, 5, 123456000, time.FixedZone("", 2*60*60))

// socketPath is a socket path in a temporary directory, short because a socket path has a length limit.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfbjournal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "socket")
}

// said collects what a port logs.
type said struct {
	mu    sync.Mutex
	lines []string
}

func (s *said) logf(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, fmt.Sprintf(format, args...))
}

func (s *said) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lines)
}

// lost is how many entries the lines say were lost.
func (s *said) lost(t *testing.T) int {
	t.Helper()
	n := 0
	for _, line := range s.all() {
		count, _, _ := strings.Cut(line, " ")
		i, err := strconv.Atoi(count)
		if err != nil {
			t.Fatalf("logged %q, want a count of lost entries", line)
		}
		n += i
	}
	return n
}

func write(t *testing.T, h slog.Handler, message string, fields ...slog.Attr) {
	t.Helper()
	r := slog.NewRecord(at, slog.LevelInfo, message, 0)
	r.AddAttrs(fields...)
	if err := h.Handle(t.Context(), r); err != nil {
		t.Fatal(err)
	}
}

// numbered writes an entry that is told by its number.
func numbered(t *testing.T, h slog.Handler, n int) {
	t.Helper()
	write(t, h, "entry", slog.Int("N", n))
}

// An entry has its message, its priority, whose it is, the event's own time and each value in a field of its own.
func TestAnEntryHasItsFields(t *testing.T) {
	path := socketPath(t)
	journal := journaltest.Listen(t, path)
	h := Open(path, t.Logf)
	defer h.Stop()
	write(t, h.WithAttrs([]slog.Attr{slog.String("KIND", "firewall")}), "Blocked it", slog.Int("PORT", 443), slog.String("EMPTY", ""))
	want := journaltest.Entry{"MESSAGE": "Blocked it", "PRIORITY": "6", "SYSLOG_IDENTIFIER": "pfblockerng", "PFB_TIME": "2026-07-01T12:30:05.123456Z",
		"PFB_KIND": "firewall", "PFB_PORT": "443", "PFB_EMPTY": ""}
	if got := journal.Next(); !maps.Equal(got, want) {
		t.Errorf("entry\n %q\nwant\n %q", got, want)
	}
}

// hostile are values that would be another field, another entry or no text if they went out as they are.
var hostile = map[string]string{
	"a\nPFB_FORGED=1":           `a\x0aPFB_FORGED=1`,
	"a\n\nMESSAGE=forged\n":     `a\x0a\x0aMESSAGE=forged\x0a`,
	"a\r\x00\x1b[2J\x7f\u009bb": `a\x0d\x00\x1b[2J\x7f\x9bb`,
	"\xff\xfea\xc3":             "\ufffd\ufffda\ufffd",
	"=":                         "=",
	"b\u00fccher \U0001f600":    "b\u00fccher \U0001f600",
	"":                          "",
}

// Whatever bytes a value or the message holds, the entry has the fields it was given and no others.
func TestNoBytesMakeASecondFieldOrEntry(t *testing.T) {
	path := socketPath(t)
	journal := journaltest.Listen(t, path)
	h := Open(path, t.Logf)
	defer h.Stop()
	for in, want := range hostile {
		write(t, h, in, slog.String("V", in))
		got := journal.Next()
		if len(got) != 5 || got["MESSAGE"] != want || got["PFB_V"] != want {
			t.Errorf("%q came as %q, want the message and PFB_V to be %q and no other field", in, got, want)
		}
	}
}

// A value that is too long for a reader of the journal is cut at a character and marked; one that fits is whole.
func TestALongValueIsCutAndMarked(t *testing.T) {
	path := socketPath(t)
	journal := journaltest.Listen(t, path)
	h := Open(path, t.Logf)
	defer h.Stop()
	for _, c := range []struct {
		value string
		whole bool
	}{{strings.Repeat("x", maxValue), true}, {strings.Repeat("x", maxValue+1), false}, {strings.Repeat("\u20ac", 1<<20), false}, {strings.Repeat("\n", 1<<20), false}} {
		write(t, h, c.value, slog.String("V", c.value))
		got := journal.Next()["PFB_V"]
		if c.whole && got != c.value {
			t.Errorf("a value of %d bytes came as %d bytes", len(c.value), len(got))
		}
		start, marked := strings.CutSuffix(got, "\u2026")
		if !c.whole && (!marked || len("PFB_V=")+len(got) > 4096 || len(start) < maxValue-4 || !utf8.ValidString(got)) {
			t.Errorf("a value of %d bytes came as %d bytes, marked %t", len(c.value), len(got), marked)
		}
	}
}

// journald's own tools read the entries: the native protocol's fields are those of the export format.
func TestJournaldReadsTheEntries(t *testing.T) {
	remote, err := exec.LookPath("systemd-journal-remote")
	if err != nil {
		remote = "/lib/systemd/systemd-journal-remote"
	}
	if _, err := os.Stat(remote); err != nil {
		t.Skip("this host has no systemd-journal-remote")
	}
	journalctl, err := exec.LookPath("journalctl")
	if err != nil {
		t.Skip("this host has no journalctl")
	}
	path := socketPath(t)
	journal := journaltest.Listen(t, path)
	h := Open(path, t.Logf)
	defer h.Stop()
	var export bytes.Buffer
	var want []map[string]string
	for in := range hostile {
		write(t, h, "m"+in, slog.String("V", "v"+in), slog.String("LONG", strings.Repeat("y", maxValue+1)))
		datagram := journal.Datagram()
		entry, err := journaltest.Decode(datagram)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, entry)
		fmt.Fprintf(&export, "__REALTIME_TIMESTAMP=%d\n__MONOTONIC_TIMESTAMP=%[1]d\n_BOOT_ID=%032x\n%s\n", len(want), 1, datagram)
	}
	file := filepath.Join(filepath.Dir(path), "test.journal")
	convert := exec.CommandContext(t.Context(), remote, "-o", file, "-")
	convert.Stdin = &export
	if out, err := convert.CombinedOutput(); err != nil {
		t.Fatalf("systemd-journal-remote: %v: %s", err, out)
	}
	out, err := exec.CommandContext(t.Context(), journalctl, "--file", file, "-o", "json", "--no-pager").Output()
	if err != nil {
		t.Fatalf("journalctl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != len(want) {
		t.Fatalf("the journal has %d entries, want %d", len(lines), len(want))
	}
	for i, line := range lines {
		var got map[string]any // a value journalctl does not show as text is no string
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatal(err)
		}
		maps.DeleteFunc(got, func(name string, _ any) bool { return strings.HasPrefix(name, "_") })
		if len(got) != len(want[i]) {
			t.Errorf("entry %d has the fields %v, want %v", i, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want[i])))
		}
		for name, value := range want[i] {
			if got[name] != value {
				t.Errorf("entry %d: %s = %v, want %q", i, name, got[name], value)
			}
		}
	}
}

// A journal that is not there loses the entries, counted once a minute; one that comes, or comes back, gets the next entry.
func TestAJournalIsFoundAgain(t *testing.T) {
	path := socketPath(t)
	var log said
	h := Open(path, log.logf)
	numbered(t, h, 0)
	for deadline := time.Now().Add(time.Minute); h.lost.Load() != 1; time.Sleep(time.Millisecond) { // until the sender gave it up
		if time.Now().After(deadline) {
			t.Fatal("STUCK: an entry without a journal is not counted as lost")
		}
	}
	for i := range 2 {
		journal := journaltest.Listen(t, path)
		for n := range 3 {
			numbered(t, h, n)
			if got := journal.Next()["PFB_N"]; got != strconv.Itoa(n) {
				t.Fatalf("journal %d got entry %s, want %d", i, got, n)
			}
		}
		_ = journal.Close()
		_ = os.Remove(path)
	}
	h.Stop()
	if got := log.all(); len(got) != 1 || !strings.HasPrefix(got[0], "1 ") || !strings.Contains(got[0], path) {
		t.Errorf("logged %q, want the one entry that was lost before the journal came", got)
	}
}

// The losses are said at most once a minute, all of them, and nothing is said without one.
func TestTheLossesAreSaidOnceAMinute(t *testing.T) {
	path := socketPath(t)
	synctest.Test(t, func(t *testing.T) {
		var log said
		h := Open(path, log.logf)
		defer h.Stop()
		numbered(t, h, 0)
		time.Sleep(reportEvery / 2)
		numbered(t, h, 1)
		numbered(t, h, 2)
		time.Sleep(reportEvery/2 - 1)
		synctest.Wait()
		if got := log.all(); len(got) != 0 {
			t.Errorf("logged %q before the minute", got)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if got := log.all(); len(got) != 1 || !strings.HasPrefix(got[0], "3 ") {
			t.Errorf("logged %q, want the 3 lost entries in one line", got)
		}
		numbered(t, h, 3) // the losses before the report have no other report coming, so this one waits a minute too
		time.Sleep(reportEvery - 1)
		synctest.Wait()
		if got := log.all(); len(got) != 1 {
			t.Errorf("logged %q, want no second line within the minute", got)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if got := log.all(); len(got) != 2 || !strings.HasPrefix(got[1], "1 ") {
			t.Errorf("logged %q, want one more line, with the one entry lost since", got)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := log.all(); len(got) != 2 {
			t.Errorf("logged %q without a further loss", got)
		}
	})
}

// Nothing waits for a journal that does not read, and the others go on: the entries that the queue holds arrive, one that
// finds it full is lost, and each entry either arrives or is counted.
func TestAFloodPastAFullJournalIsCounted(t *testing.T) {
	t.Parallel() // it waits out a port's own bound
	stuckPath, path := socketPath(t), socketPath(t)
	stuck, journal := journaltest.Listen(t, stuckPath), journaltest.Listen(t, path)
	var log said
	h, other := Open(stuckPath, log.logf), Open(path, t.Logf)
	defer other.Stop()
	const flood = 3 * maxQueued // the kernel's own queue holds some hundreds
	for n := range flood {
		numbered(t, h, n) // returns while nobody reads
	}
	numbered(t, other, 7)
	if got := journal.Next()["PFB_N"]; got != "7" {
		t.Errorf("the other journal got entry %s, want 7", got)
	}
	if h.lost.Load() == 0 {
		t.Fatal("no entry is lost past the bound")
	}

	arrived, held := make(chan []int), make(chan struct{})
	go func() { // until the marker, which the test sends last
		var got []int
		for {
			b := make([]byte, 4096)
			n, err := stuck.Read(b)
			if err != nil {
				break
			}
			if string(b[:n]) == "end" {
				break
			}
			e, _ := journaltest.Decode(b[:n])
			i, _ := strconv.Atoi(e["PFB_N"])
			if got = append(got, i); len(got) == maxQueued {
				close(held)
			}
		}
		arrived <- got
	}()
	select { // before the stop, which gives what is left a second only
	case <-held:
	case <-time.After(time.Minute):
		t.Fatalf("fewer than the %d entries that the queue holds arrived", maxQueued)
	}
	h.Stop()
	marker, err := net.Dial("unixgram", stuckPath)
	if err == nil {
		_, err = marker.Write([]byte("end"))
	}
	if err != nil {
		t.Fatal(err)
	}
	defer marker.Close()
	got := <-arrived
	if len(got)+log.lost(t) != flood {
		t.Errorf("%d entries arrived and %d are counted as lost, want %d together", len(got), log.lost(t), flood)
	}
	// The oldest ones arrive. A flood that lasts longer than sendWait can have gaps after them: the sender dials again, and what the new
	// socket takes makes room in the queue (#5026).
	for i, n := range got {
		if i < maxQueued && n != i || i > 0 && n <= got[i-1] {
			t.Fatalf("entry %d arrived at place %d, after %v: want the oldest ones, in order", n, i, got[max(i-1, 0):i])
		}
	}
}

// A journal that stands still with its socket in place is left for the one that took its path, which gets what the old
// socket did not take. What the old socket took and nobody read is lost, and no count shows it.
func TestAFullJournalIsLeftForItsSuccessor(t *testing.T) {
	t.Parallel() // it waits out a port's own bound
	path := socketPath(t)
	journaltest.Listen(t, path) // stays open, and does not read
	h := Open(path, t.Logf)
	defer h.Stop()
	const entries = maxQueued / 2 // more than the kernel takes for it
	for n := range entries {
		numbered(t, h, n)
	}
	successor := journaltest.Listen(t, path+".new")
	if err := os.Rename(path+".new", path); err != nil { // at once: a path without a socket loses entries
		t.Fatal(err)
	}
	for successor.Next()["PFB_N"] != strconv.Itoa(entries-1) {
	}
	if n := h.lost.Load(); n != 0 {
		t.Errorf("%d entries are counted as lost", n)
	}
}

// Stop ends while the journal does not read, and counts what it leaves.
func TestStopDoesNotWaitForAFullJournal(t *testing.T) {
	t.Parallel() // it waits out a port's own bound
	path := socketPath(t)
	journaltest.Listen(t, path)
	var log said
	h := Open(path, log.logf)
	for n := range maxQueued {
		numbered(t, h, n)
	}
	h.Stop()
	if log.lost(t) == 0 {
		t.Error("Stop counts no entry that the journal did not take")
	}
}
