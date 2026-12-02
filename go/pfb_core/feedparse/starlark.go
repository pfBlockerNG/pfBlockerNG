package feedparse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/starscript"
)

// IsStarScript reports whether the list script at path is a Starlark one, which RunStarPreScript runs (#4365).
func IsStarScript(path string) bool { return strings.HasSuffix(path, ".star") }

// RunStarPreScript is RunPreScript for a Starlark list script (#4365): transform(text, family) gets the normalized feed and
// family ("_v4", "_v6" or "dnsbl") and returns the list of strings written to staged, one per row. It runs in a pfb-core
// child (starscript.Main, load() resolved as ResolveListScript), killed at the limit or on ctx end as RunPreScript's
// script; a script error is PreScriptExit (status 1), logged.
func RunStarPreScript(ctx context.Context, script string, dirs []string, norm, staged string, log io.Writer, family string) PreScriptResult {
	failed := func(reason string, status int) PreScriptResult {
		os.Remove(staged)
		return PreScriptResult{Path: norm, Reason: reason, Status: status}
	}
	if log == nil {
		log = io.Discard
	}
	text, err := os.ReadFile(norm)
	if err != nil {
		return failed(PreScriptStage, 0)
	}
	var rows []string
	if reason, status := runStarScript(ctx, log, script, dirs, "transform", &rows, string(text), family); reason != "" {
		return failed(reason, status)
	}
	if err := os.WriteFile(staged, []byte(strings.Join(append(rows, ""), "\n")), 0o644); err != nil {
		return failed(PreScriptStage, 0)
	}
	return PreScriptResult{OK: true, Path: staged}
}

// runStarScript runs script's function call on args in a pfb-core child under runScript and decodes its value into
// result: runScript's reason and status, and PreScriptExit (status 1) for a value result cannot hold.
func runStarScript(ctx context.Context, log io.Writer, script string, dirs []string, call string, result any, args ...any) (reason string, status int) {
	self, err := os.Executable()
	if err != nil {
		return PreScriptExit, 127
	}
	req, err := json.Marshal(args)
	if err == nil {
		req, err = json.Marshal(starscript.Request{Script: script, Dirs: dirs, Call: call, Args: req})
	}
	if err != nil {
		return PreScriptStage, 0
	}
	var out bytes.Buffer
	if reason, status = runScript(ctx, bytes.NewReader(req), &out, log, self, []string{starscript.Arg}); reason != "" {
		return reason, status
	}
	if err := json.Unmarshal(out.Bytes(), result); err != nil {
		fmt.Fprintf(log, "Starlark script %s: %s returned the wrong type of value: %v\n", script, call, err)
		return PreScriptExit, 1
	}
	return "", 0
}
