package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Issue #4519 M2: Core trims its logs only while no Update can be admitted. While an Update holds the admission the trim does
// not run, and the maintenance run still succeeds; while the trim runs, it holds the admission an Update takes (an Update asked for
// meanwhile waits for it, issue #6328), so no Update appends to a log while it is rewritten.
func TestTheLogTrimRunsOnlyWhileNoUpdateCanBeAdmitted(t *testing.T) {
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	ran, trims := 0, 0
	run := func(context.Context) error { ran++; return nil }
	var admissionDuringTrim error
	trim := func() error {
		trims++
		admissionDuringTrim = gate.Hold(func() error { return nil })
		return nil
	}
	lane := withLogTrim(run, gate.Hold, trim, t.Logf)

	// Given an Update that holds the admission
	held := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error)
	go func() {
		done <- gate.Hold(func() error { close(held); <-release; return nil })
	}()
	<-held

	// When the maintenance lane runs, then the tick runs and the trim does not
	if err := lane(context.Background()); err != nil {
		t.Fatalf("a maintenance run beside an Update failed: %v", err)
	}
	if ran != 1 || trims != 0 {
		t.Fatalf("beside an Update: the tick ran %d times and the trim %d times, want 1 and 0", ran, trims)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// When it runs with no Update, then the trim runs, and an Update cannot start until it ends
	if err := lane(context.Background()); err != nil {
		t.Fatal(err)
	}
	if trims != 1 {
		t.Fatalf("the trim ran %d times, want once", trims)
	}
	if !errors.Is(admissionDuringTrim, update.ErrRunning) {
		t.Errorf("the admission asked for during the trim got %v, want ErrRunning: the trim holds it", admissionDuringTrim)
	}
}

// A trim that fails is logged; it does not fail the maintenance run, whose tick already ran.
func TestAFailedLogTrimIsLoggedNotReturned(t *testing.T) {
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	var logged []string
	logf := func(format string, args ...any) { logged = append(logged, format) }
	lane := withLogTrim(func(context.Context) error { return nil }, gate.Hold, func() error { return errors.New("disk full") }, logf)

	if err := lane(context.Background()); err != nil {
		t.Fatalf("a failed trim failed the run: %v", err)
	}
	if len(logged) != 1 {
		t.Errorf("logged %q, want one line", logged)
	}
}

// A failed tick is returned as before, and the trim still runs: Core's logs are Core's whatever the tick did.
func TestAFailedTickIsReturnedAndTheTrimStillRuns(t *testing.T) {
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	trims := 0
	tickErr := errors.New("exit status 42")
	lane := withLogTrim(func(context.Context) error { return tickErr }, gate.Hold, func() error { trims++; return nil }, t.Logf)

	if err := lane(context.Background()); !errors.Is(err, tickErr) {
		t.Errorf("run = %v, want the tick's error", err)
	}
	if trims != 1 {
		t.Errorf("the trim ran %d times, want once", trims)
	}
}

// Core trims each of its logs in its log folder with the caps of its setting (the one the PHP log of the same kind used), and
// leaves a log without caps, and any other file, alone.
func TestCoreTrimsEachOfItsLogsWithItsCaps(t *testing.T) {
	dir := t.TempDir()
	logs := []string{"pfblockerng.log", "error.log", "extras.log", "dnsbl.log", "dns_reply.log", "dnsbl_parsed_error.log",
		"ip_parsed_error.log", "ip_block.log", "ip_permit.log", "ip_match.log", "unified.log", "py_error.log", "other.log"}
	for _, name := range logs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("a\nb\nc\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	values := map[string]any{"logMaxLinesLog": int64(1), "logMaxLinesErrlog": int64(1), "logMaxLinesExtraslog": int64(1),
		"logMaxLinesDnslog": int64(1), "logMaxLinesDnsreplylog": int64(1), "logMaxLinesDnsblParseErr": int64(1),
		"logMaxLinesIpParseErr": int64(2), "logMaxLinesIpBlocklog": int64(1), "logMaxLinesIpPermitlog": int64(2),
		"logMaxLinesIpMatchlog": int64(1), "logMaxLinesUnilog": int64(2)}

	read := func(name string) string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
	var held []string // the logs that change while the event log is held: it waits for no other's trim
	hold := func(trim func() error) error {
		before := map[string]string{}
		for _, name := range logs {
			before[name] = read(name)
		}
		err := trim()
		for _, name := range logs {
			if read(name) != before[name] {
				held = append(held, name)
			}
		}
		return err
	}

	if err := trimCoreLogs(dir, values, time.Now(), hold); err != nil {
		t.Fatal(err)
	}

	if want := []string{"ip_block.log", "ip_permit.log", "ip_match.log", "unified.log"}; !slices.Equal(held, want) {
		t.Errorf("the event log is held for %q, want %q", held, want)
	}
	want := map[string]string{"pfblockerng.log": "c\n", "error.log": "c\n", "extras.log": "c\n", "dnsbl.log": "c\n",
		"dns_reply.log": "c\n", "dnsbl_parsed_error.log": "c\n", "ip_parsed_error.log": "b\nc\n", "py_error.log": "a\nb\nc\n",
		"ip_block.log": "c\n", "ip_permit.log": "b\nc\n", "ip_match.log": "c\n", "unified.log": "b\nc\n", "other.log": "a\nb\nc\n"}
	for name, content := range want {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != content {
			t.Errorf("%s = %q, want %q", name, b, content)
		}
	}
}

// py_error.log has no setting of its own: Core cuts it to a fixed 20000 lines, in place, whatever the maintenance settings
// hold, and leaves a shorter one as it is.
func TestPyErrorLogIsCutToAFixedLineCapWithNoSetting(t *testing.T) {
	const fixed = 20000
	for _, values := range []map[string]any{{}, {"logMaxLinesLog": int64(1), "logMaxLinesErrlog": int64(1), "logMaxDaysErrlog": int64(1)}} {
		dir := t.TempDir()
		path := filepath.Join(dir, "py_error.log")
		var b strings.Builder
		for i := 1; i <= fixed+5; i++ {
			fmt.Fprintf(&b, "2026-12-19 12:00:00,000|ERROR| line %d\n", i)
		}
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}

		if err := trimCoreLogs(dir, values, time.Now(), freely); err != nil {
			t.Fatal(err)
		}

		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(got), "\n"), "\n")
		if len(lines) != fixed || !strings.HasSuffix(lines[0], "| line 6") || !strings.HasSuffix(lines[len(lines)-1], fmt.Sprintf("| line %d", fixed+5)) {
			t.Errorf("settings %v: py_error.log has %d lines from %q to %q, want %d from line 6 to line %d", values, len(lines), lines[0], lines[len(lines)-1], fixed, fixed+5)
		}
		if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
			t.Errorf("settings %v: py_error.log was replaced, want it cut in place (%v)", values, err)
		}

		short := "2026-12-19 12:00:00,000|ERROR| one\n"
		if err := os.WriteFile(path, []byte(short), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := trimCoreLogs(dir, values, time.Now(), freely); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != short {
			t.Errorf("settings %v: a short py_error.log became %q, want it left as it is", values, got)
		}
	}
}

// A log whose caps are not set (0: no limit, no age) is not trimmed, and a log that cannot be trimmed does not stop the others.
func TestALogThatCannotBeTrimmedDoesNotStopTheOthers(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "dnsbl.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "error.log"), []byte("a\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extras.log"), []byte("a\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := trimCoreLogs(dir, map[string]any{"logMaxLinesDnslog": int64(1), "logMaxLinesErrlog": int64(1)}, time.Now(), freely)

	if err == nil {
		t.Error("the link was not reported")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "error.log")); string(b) != "b\n" {
		t.Errorf("error.log = %q, want it trimmed after the link failed", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "extras.log")); string(b) != "a\nb\n" {
		t.Errorf("extras.log = %q, want it left alone without caps", b)
	}
}

// Core's own pfblockerng.log, error.log and extras.log hold lines with no timestamp ("Core Updater: ..."), so an age cap
// cannot date them: only their line cap applies, and an age cap leaves them as they are rather than emptying them.
func TestCoresUnstampedLogsKeepTheirLinesUnderAnAgeCap(t *testing.T) {
	dir := t.TempDir()
	content := "Core Updater: one\nCore Updater: two\nCore Updater: three\n"
	for _, name := range []string{"pfblockerng.log", "error.log", "extras.log"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	values := map[string]any{"logMaxDaysLog": int64(30), "logMaxDaysErrlog": int64(30), "logMaxDaysExtraslog": int64(30),
		"logMaxLinesExtraslog": int64(1)}

	if err := trimCoreLogs(dir, values, time.Now(), freely); err != nil {
		t.Fatal(err)
	}

	want := map[string]string{"pfblockerng.log": content, "error.log": content, "extras.log": "Core Updater: three\n"}
	for name, w := range want {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != w {
			t.Errorf("%s = %q, want %q", name, b, w)
		}
	}
}

// The trim reads its caps from the maintenance settings and dates each log by its own column: dnsbl.log by its second field,
// the parse-error logs by their first.
func TestTheTrimmerDatesEachLogByItsOwnColumn(t *testing.T) {
	dir := t.TempDir()
	old, fresh := time.Now().AddDate(0, 0, -10).Format(time.DateTime), time.Now().Format(time.DateTime)
	logs := map[string][2]string{
		"dnsbl.log":           {"DNSBL," + old + ",a\nDNSBL," + fresh + ",b\n", "DNSBL," + fresh + ",b\n"},
		"ip_parsed_error.log": {old + ",a\n" + fresh + ",b\n", fresh + ",b\n"},
	}
	for name, l := range logs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(l[0]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	trim := logTrimmer(dir, laneSettingsOver(t, map[string]any{"logMaxDaysDnslog": 3, "logMaxDaysIpParseErr": 3}, t.Logf))

	if err := trim(); err != nil {
		t.Fatal(err)
	}

	for name, l := range logs {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != l[1] {
			t.Errorf("%s = %q, want %q", name, b, l[1])
		}
	}
}

// A maintenance run that ends because Core is stopping (its context ended) starts no trim: Core's shutdown does not wait for a
// scan of its logs.
func TestNoTrimStartsOnceCoreIsStopping(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	trims := 0
	lane := withLogTrim(func(context.Context) error { return context.Canceled },
		func(fn func() error) error { return fn() }, func() error { trims++; return nil }, t.Logf)

	if err := lane(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("the run returned %v, want the tick's own result", err)
	}

	if trims != 0 {
		t.Errorf("the trim ran %d times after Core began stopping, want none", trims)
	}
}
