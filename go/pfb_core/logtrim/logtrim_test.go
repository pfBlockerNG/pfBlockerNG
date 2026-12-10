package logtrim

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local)

func stamp(daysAgo int) string { return now.AddDate(0, 0, -daysAgo).Format("2006-01-02 15:04:05") }

func write(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dnsbl.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(info.Sys().(*syscall.Stat_t).Ino)
}

// The line cap keeps the newest lines, as tail -n does, and rewrites the log in place: a shipper keyed on the inode (#264)
// sees the same file.
func TestTheLineCapKeepsTheNewestLinesInPlace(t *testing.T) {
	path := write(t, "a\n", "b\n", "c\n", "d\n")
	before := inode(t, path)

	trimmed, err := Trim(path, Cap{Lines: 2}, Unstamped, now)

	if err != nil || !trimmed {
		t.Fatalf("Trim = %v, %v; want a trim", trimmed, err)
	}
	if got := read(t, path); got != "c\nd\n" {
		t.Errorf("log = %q, want the last two lines", got)
	}
	if inode(t, path) != before {
		t.Error("the log was replaced, not rewritten in place")
	}
}

// Neither cap set, or a log under its caps: the log is left as it is.
func TestALogUnderItsCapsIsLeftAlone(t *testing.T) {
	for name, c := range map[string]Cap{"no caps": {}, "under the line cap": {Lines: 5}, "within the margin": {Lines: 3, MarginPct: 50}} {
		t.Run(name, func(t *testing.T) {
			path := write(t, stamp(9)+" a\n", stamp(8)+" b\n", stamp(7)+" c\n", stamp(6)+" d\n")
			if c.Lines == 5 {
				path = write(t, "a\n", "b\n", "c\n")
			}

			trimmed, err := Trim(path, c, Unstamped, now)

			if err != nil || trimmed {
				t.Errorf("Trim = %v, %v; want nothing done", trimmed, err)
			}
		})
	}
}

// The age cap drops the leading lines older than the cap, and a line whose timestamp cannot be read counts as expired
// (ADR-60 S2.2); from the first fresh line on everything is kept.
func TestTheAgeCapDropsTheExpiredLeadingLines(t *testing.T) {
	for name, tc := range map[string]struct {
		mode  Mode
		lines []string
		want  string
	}{
		"field0": {Field0, []string{stamp(5) + ",old\n", "garbled\n", stamp(1) + ",new\n", "no stamp after a fresh line\n"},
			stamp(1) + ",new\nno stamp after a fresh line\n"},
		"field1": {Field1, []string{"DNSBL," + stamp(5) + ",old\n", "DNSBL," + stamp(1) + ",new\n"}, "DNSBL," + stamp(1) + ",new\n"},
	} {
		t.Run(name, func(t *testing.T) {
			path := write(t, tc.lines...)

			trimmed, err := Trim(path, Cap{Days: 3}, tc.mode, now)

			if err != nil || !trimmed {
				t.Fatalf("Trim = %v, %v; want a trim", trimmed, err)
			}
			if got := read(t, path); got != tc.want {
				t.Errorf("log = %q, want %q", got, tc.want)
			}
		})
	}
}

// A timestamp that only parses by overflowing into another date is no timestamp.
func TestAnInvalidDateIsNoTimestamp(t *testing.T) {
	path := write(t, "2026-13-45 99:99:99,overflowed\n", stamp(1)+",new\n")

	if _, err := Trim(path, Cap{Days: 3}, Field0, now); err != nil {
		t.Fatal(err)
	}

	if got := read(t, path); got != stamp(1)+",new\n" {
		t.Errorf("log = %q, want the overflowed line dropped", got)
	}
}

// The age pass runs only once the oldest line is past the cap widened by the margin (#1109).
func TestTheAgeMarginDefersTheTrim(t *testing.T) {
	path := write(t, stamp(4)+",a\n", stamp(1)+",b\n")

	trimmed, err := Trim(path, Cap{Days: 3, MarginPct: 50}, Field0, now)

	if err != nil || trimmed {
		t.Errorf("Trim = %v, %v; want nothing done within 3 days plus 50%%", trimmed, err)
	}
}

// Both caps: the line cap picks the candidate, the age cap trims it.
func TestBothCapsApply(t *testing.T) {
	path := write(t, stamp(9)+",a\n", stamp(8)+",b\n", stamp(1)+",c\n", stamp(0)+",d\n")

	if _, err := Trim(path, Cap{Lines: 3, Days: 3}, Field0, now); err != nil {
		t.Fatal(err)
	}

	if got := read(t, path); got != stamp(1)+",c\n"+stamp(0)+",d\n" {
		t.Errorf("log = %q", got)
	}
}

// A missing log is nothing to trim; a link is never followed, and its target is left as it was.
func TestAMissingLogOrALinkIsLeftAlone(t *testing.T) {
	dir := t.TempDir()
	if trimmed, err := Trim(filepath.Join(dir, "absent.log"), Cap{Lines: 1}, Unstamped, now); err != nil || trimmed {
		t.Errorf("missing log: Trim = %v, %v", trimmed, err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.log")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, err := Trim(link, Cap{Lines: 1}, Unstamped, now); err == nil {
		t.Error("a link was trimmed")
	}

	if got := read(t, target); got != "a\nb\nc\n" {
		t.Errorf("the link's target = %q, want it unchanged", got)
	}
}

// An unterminated last line is a line, as tail(1) counts it (#1257).
func TestAnUnterminatedLastLineIsALine(t *testing.T) {
	path := write(t, "a\n", "b\n", "c")

	if _, err := Trim(path, Cap{Lines: 2}, Unstamped, now); err != nil {
		t.Fatal(err)
	}

	if got := read(t, path); got != "b\nc" {
		t.Errorf("log = %q", got)
	}
}

// The scratch copy goes, whatever the outcome.
func TestTheTrimLeavesNoScratchFile(t *testing.T) {
	path := write(t, "a\n", "b\n", "c\n")

	if _, err := Trim(path, Cap{Lines: 1}, Unstamped, now); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the folder holds %v, want the log alone", entries)
	}
}

// An age cap past what a time.Duration holds (the settings allow 3,650,000 days, and a margin widens it) keeps a fresh log as
// it is: it never wraps into a cutoff in the future that drops every line.
func TestAnAgeCapPastADurationKeepsAFreshLog(t *testing.T) {
	for name, c := range map[string]Cap{
		"the largest age cap":          {Days: 3650000},
		"an age cap widened by margin": {Days: 36500, MarginPct: 200},
	} {
		t.Run(name, func(t *testing.T) {
			path := write(t, stamp(1)+",fresh\n")

			trimmed, err := Trim(path, c, Field0, now)

			if err != nil || trimmed {
				t.Errorf("Trim = %v, %v; want a fresh log left alone", trimmed, err)
			}
			if got := read(t, path); got != stamp(1)+",fresh\n" {
				t.Errorf("log = %q, want it as it was", got)
			}
		})
	}
}

// A log whose lines carry no timestamp cannot be dated: an age cap leaves it as it is, and only its line cap applies.
func TestAnUnstampedLogTakesOnlyTheLineCap(t *testing.T) {
	path := write(t, "a\n", "b\n", "c\n")

	if trimmed, err := Trim(path, Cap{Days: 3}, Unstamped, now); err != nil || trimmed {
		t.Errorf("age cap alone: Trim = %v, %v; want nothing done", trimmed, err)
	}
	if _, err := Trim(path, Cap{Lines: 1, Days: 3}, Unstamped, now); err != nil {
		t.Fatal(err)
	}

	if got := read(t, path); got != "c\n" {
		t.Errorf("log = %q, want the last line", got)
	}
}

// A log with a second hard link is refused: the trim would rewrite the other name's file too.
func TestAHardLinkedLogIsLeftAlone(t *testing.T) {
	path := write(t, "a\n", "b\n", "c\n")
	other := filepath.Join(t.TempDir(), "other")
	if err := os.Link(path, other); err != nil {
		t.Fatal(err)
	}

	if _, err := Trim(path, Cap{Lines: 1}, Unstamped, now); err == nil {
		t.Error("a hard-linked log was trimmed")
	}

	if got := read(t, other); got != "a\nb\nc\n" {
		t.Errorf("the other name's file = %q, want it unchanged", got)
	}
}

// A row with no line break for many MiB (a hook's output in Core's main log) is streamed, never held whole: the trim's memory
// stays bounded whether the row is dropped or kept, and a kept row is kept whole.
func TestALongRowIsStreamedNotHeldWhole(t *testing.T) {
	long := strings.Repeat("x", 16<<20)
	for name, tc := range map[string]struct {
		lines []string
		c     Cap
		mode  Mode
		want  string
	}{
		"dropped by the line cap":    {[]string{long + "\n", "b\n"}, Cap{Lines: 1}, Unstamped, "b\n"},
		"kept by the line cap":       {[]string{"a\n", long}, Cap{Lines: 1}, Unstamped, long},
		"dropped as having no stamp": {[]string{long + "\n", stamp(1) + ",b\n"}, Cap{Days: 3}, Field0, stamp(1) + ",b\n"},
	} {
		t.Run(name, func(t *testing.T) {
			path := write(t, tc.lines...)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)

			trimmed, err := Trim(path, tc.c, tc.mode, now)

			runtime.ReadMemStats(&after)
			if err != nil || !trimmed {
				t.Fatalf("Trim = %v, %v; want a trim", trimmed, err)
			}
			if got := read(t, path); got != tc.want {
				t.Errorf("log = %d bytes, want %d", len(got), len(tc.want))
			}
			if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8<<20 {
				t.Errorf("the trim allocated %d bytes for a %d-byte row, want it streamed", alloc, len(long))
			}
		})
	}
}
