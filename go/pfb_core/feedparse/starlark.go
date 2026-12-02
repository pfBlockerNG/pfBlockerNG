package feedparse

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/starscript"
)

// A binary that links feedparse (pfb-core, its test binaries) is the child that runs a Starlark list script, as the
// update package's binary is its worker.
func init() {
	if len(os.Args) > 1 && os.Args[1] == starscript.Arg {
		os.Exit(starscript.Main(os.Stdin, os.Stdout, os.Stderr, ResolveListScript))
	}
}

// RunStarPreScript is RunPreScript for a Starlark list script (#4365): transform(text, family) gets the normalized feed's
// bytes and family ("_v4", "_v6" or "dnsbl") and returns the list of strings written to staged, one per row. It runs in a
// pfb-core child (starscript.Main, load() resolved as ResolveListScript) that reads norm and writes staged itself, killed
// at the limit or on ctx end as RunPreScript's script; a script error or a value that is no list of strings is
// PreScriptExit (status 1), logged.
func RunStarPreScript(ctx context.Context, script string, dirs []string, norm, staged string, log io.Writer, family string) PreScriptResult {
	failed := func(reason string, status int) PreScriptResult {
		os.Remove(staged)
		return PreScriptResult{Path: norm, Reason: reason, Status: status}
	}
	self, err := os.Executable()
	if err != nil {
		return failed(PreScriptExit, 127)
	}
	args, err := json.Marshal([]string{family})
	if err == nil {
		args, err = json.Marshal(starscript.Request{Script: script, Dirs: dirs, Call: "transform", Args: args, Input: norm, Output: staged})
	}
	if err != nil {
		return failed(PreScriptStage, 0)
	}
	if reason, status := runScript(ctx, bytes.NewReader(args), log, log, self, []string{starscript.Arg}); reason != "" {
		return failed(reason, status)
	}
	return PreScriptResult{OK: true, Path: staged}
}
