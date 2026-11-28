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
	// with the switch the refusal is gone: what remains is the loop's own check of its paths, not this refusal
	run(ctx, coreArgs(dir, "run", "--update-cmd", "/bin/true", "--update-loop", "--db-dir", "relative"), &stderr)
	if strings.Contains(stderr.String(), "--update-cmd needs --update-loop") {
		t.Errorf("stderr = %q, want no refusal with the switch", stderr.String())
	}
}
