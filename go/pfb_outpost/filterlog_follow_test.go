package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// logRig is a log file as syslogd and newsyslog leave it: the test writes through the descriptor syslogd would hold.
type logRig struct {
	t      *testing.T
	path   string
	syslog *os.File
	f      *follower
}

func newLogRig(t *testing.T) *logRig {
	r := &logRig{t: t, path: filepath.Join(t.TempDir(), "filter.log")}
	r.f = &follower{path: r.path}
	t.Cleanup(r.f.close)
	return r
}

// reopen is syslogd on HUP: it opens the file now at the path.
func (r *logRig) reopen() {
	r.t.Helper()
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = f.Close() })
	r.syslog = f
}

func (r *logRig) write(text string) {
	r.t.Helper()
	if _, err := r.syslog.WriteString(text); err != nil {
		r.t.Fatal(err)
	}
}

// rotate is newsyslog: it moves the file away and starts a new one with its own line; syslogd keeps the old one.
func (r *logRig) rotate(n int) {
	r.t.Helper()
	if err := os.Rename(r.path, fmt.Sprintf("%s.%d", r.path, n)); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.path, []byte("Dec 16 09:40:47 pfSense newsyslog[12376]: logfile turned over due to size>500K\n"), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func fl(n int) string { return fmt.Sprintf("Dec 16 09:40:35 pfSense filterlog[68428]: %d\n", n) }

// want polls once and checks the filterlog lines' numbers, in order.
func (r *logRig) want(numbers ...string) {
	r.t.Helper()
	var got []string
	if err := r.f.poll(func(l string) {
		if _, n, ok := strings.Cut(l, "]: "); ok && strings.Contains(l, "filterlog") {
			got = append(got, n)
		}
	}); err != nil {
		r.t.Fatal(err)
	}
	if !slices.Equal(got, numbers) {
		r.t.Errorf("got lines %q, want %q", got, numbers)
	}
}

func TestTheFollowerStartsAtTheEndAndGivesEachLineOnce(t *testing.T) {
	r := newLogRig(t)
	r.reopen()
	r.write(fl(1))
	r.want()
	r.write(fl(2) + fl(3))
	r.want("2", "3")
	r.want()
}

func TestAnUnfinishedLineWaitsForItsEnd(t *testing.T) {
	r := newLogRig(t)
	r.reopen()
	r.want()
	line := fl(12)
	r.write(fl(1) + line[:len(line)-2])
	r.want("1")
	r.write(line[len(line)-2:])
	r.want("12")
}

func TestALogThatAppearsLaterIsReadFromItsStart(t *testing.T) {
	r := newLogRig(t)
	r.want()
	r.reopen()
	r.write(fl(1))
	r.want("1")
}

// syslogd writes to the old file until newsyslog's HUP reaches it, so the old one is read until syslogd's first line in the new.
func TestALineWrittenToTheOldFileAfterTheRotationIsNotMissed(t *testing.T) {
	r := newLogRig(t)
	r.reopen()
	r.want()
	r.write(fl(1))
	r.rotate(0)
	r.write(fl(2))
	r.want("1", "2")
	r.write(fl(3)) // the HUP is still on its way
	r.want("3")
	r.write(fl(4))
	r.reopen()
	r.write(fl(5))
	r.want("4", "5")
	r.want()
	if n := len(r.f.files); n != 1 {
		t.Errorf("%d files are still open, want the new one alone", n)
	}
	r.write(fl(6))
	r.want("6")
}

func TestQuietRotationsKeepAtMostTwoFilesOpen(t *testing.T) {
	r := newLogRig(t)
	r.reopen()
	r.want()
	for n := range 5 {
		r.rotate(n)
		r.reopen()
		r.want()
		if open := len(r.f.files); open > 2 {
			t.Fatalf("after rotation %d, %d files are open", n+1, open)
		}
	}
	r.write(fl(1))
	r.want("1")
}

func TestATruncatedLogIsReadFromItsStart(t *testing.T) {
	r := newLogRig(t)
	r.reopen()
	r.write(fl(0) + fl(0) + fl(0))
	r.want()
	if err := os.Truncate(r.path, 0); err != nil { // before any line was read
		t.Fatal(err)
	}
	r.write(fl(9))
	r.want("9")
	r.write(fl(1) + fl(2) + "half a filterlog]: li")
	r.want("1", "2")
	if err := os.Truncate(r.path, 0); err != nil {
		t.Fatal(err)
	}
	r.write(fl(3))
	r.want("3")
}

// A first look that fails is no look: the next one starts at the end, not with the lines of before.
func TestAFirstLookThatFailsDoesNotCount(t *testing.T) {
	r := newLogRig(t)
	r.f.path = filepath.Join(r.path, "below-a-file")
	r.reopen()
	r.write(fl(1))
	if err := r.f.poll(func(string) {}); err == nil {
		t.Fatal("a path below a file can be looked at")
	}
	r.f.path = r.path
	r.want()
	r.write(fl(2))
	r.want("2")
}

func TestABacklogLargerThanOneReadIsGivenWhole(t *testing.T) {
	r := newLogRig(t)
	r.reopen()
	r.want()
	var text strings.Builder
	var want []string
	for n := range 5000 {
		text.WriteString(fl(n))
		want = append(want, fmt.Sprint(n))
	}
	r.write(text.String())
	r.want(want...)
}
