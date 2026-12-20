package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// The test binary keeps the program mode: the API, gate, scheduler and restart tests drive Core through a fake Update program.
func init() { programMode = true }

// #3977: after the cutover an Update is the Core Updater loop. Without --update-loop, Core would run the PHP program with a
// version 1 request, which the Outpost no longer serves, so a production pfb-core refuses --update-cmd without the switch, as
// a usage error before it serves anything (docs/misc/core-api-protocol.md).
func TestAnUpdateProgramWithoutTheLoopIsRefusedOutsideTheTestBinary(t *testing.T) {
	programMode = false
	t.Cleanup(func() { programMode = true })
	dir := scratchDir(t)
	// the watchdog only salvages a Core that serves instead of refusing; the assertion is the exit status
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	var stderr bytes.Buffer
	if code := run(ctx, coreArgs(dir, "run", "--update-cmd", "/bin/true"), &stderr); code != 2 {
		t.Fatalf("run with --update-cmd and no --update-loop = %d, want the usage error 2", code)
	}
	if !strings.Contains(stderr.String(), "pfb-core: --update-cmd needs --update-loop") {
		t.Errorf("stderr = %q, want the refusal", stderr.String())
	}
	stderr.Reset()
	// With the switch the refusal is gone and the start goes on to the loop's own check of its paths: a relative --zoneinfo
	// (a plain string flag, so the flag parser takes it) is refused there, which only a start past this refusal reaches.
	if code := run(ctx, coreArgs(dir, "run", "--update-cmd", "/bin/true", "--update-loop", "--zoneinfo", "relative"), &stderr); code != 2 {
		t.Fatalf("run with the switch and a relative --zoneinfo = %d, want the usage error 2", code)
	}
	if got := stderr.String(); strings.Contains(got, "--update-cmd needs --update-loop") || !strings.Contains(got, `pfb-core: --zoneinfo "relative" is not an absolute`) {
		t.Errorf("stderr = %q, want the loop's refusal of --zoneinfo and not the refusal of --update-cmd", got)
	}
}

// WHEN Core is started to serve with --hook-dir and no Update loop, or with --hook-user, THEN it is a usage error: only an
// Update runs hooks from that folder (#5107), as its own user.
func TestTheHookFlagsAreRefusedWhereNoHookRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--hook-dir", "/hooks"}, "pfb-core: --hook-dir needs --run-hooks or --update-loop\n"},
		{[]string{"--hook-dir", "/ho\noks", "--update-cmd", "/bin/true", "--update-loop"}, "pfb-core: --hook-dir \"/ho\\noks\" "},
		{[]string{"--hook-user", "nobody", "--update-cmd", "/bin/true", "--update-loop"}, "pfb-core: --hook-user needs --run-hooks\n"},
	} {
		var stderr bytes.Buffer
		if code := run(ctx, coreArgs(scratchDir(t), "run", c.args...), &stderr); code != 2 || !strings.Contains(stderr.String(), c.want) {
			t.Errorf("run with %q = %d, stderr %q; want the usage error 2 and %q", c.args, code, stderr.String(), c.want)
		}
	}
}
