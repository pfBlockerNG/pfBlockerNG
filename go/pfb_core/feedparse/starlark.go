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

// A binary that links feedparse (pfb-core, its test binaries) is the child that runs a Starlark list script, as the
// update package's binary is its worker.
func init() {
	if len(os.Args) > 1 && os.Args[1] == starscript.Arg {
		os.Exit(starscript.Main(os.Stdin, os.Stdout, os.Stderr, ResolveListScript))
	}
}

// RunStarPreScript is RunPreScript for a Starlark list script (#4365): transform(text, family) gets the normalized feed and
// family ("_v4", "_v6" or "dnsbl") and returns the list of strings written to staged, one per row. It runs in a pfb-core
// child (starscript.Main, load() resolved as ResolveListScript), killed at the limit or on ctx end as RunPreScript's
// script; a script error or a value that is no list of strings is PreScriptExit (status 1), logged.
func RunStarPreScript(ctx context.Context, script string, dirs []string, norm, staged string, log io.Writer, family string) PreScriptResult {
	failed := func(reason string, status int) PreScriptResult {
		os.Remove(staged)
		return PreScriptResult{Path: norm, Reason: reason, Status: status}
	}
	if log == nil {
		log = io.Discard
	}
	self, err := os.Executable()
	if err != nil {
		return failed(PreScriptExit, 127)
	}
	text, err := os.ReadFile(norm)
	if err != nil {
		return failed(PreScriptStage, 0)
	}
	args, err := json.Marshal([]string{string(text), family})
	if err != nil {
		return failed(PreScriptStage, 0)
	}
	req, err := json.Marshal(starscript.Request{Script: script, Dirs: dirs, Call: "transform", Args: args})
	if err != nil {
		return failed(PreScriptStage, 0)
	}
	var out bytes.Buffer
	if reason, status := runScript(ctx, bytes.NewReader(req), &out, log, self, []string{starscript.Arg}); reason != "" {
		return failed(reason, status)
	}
	var values []any // null, or a null or non-string row, is refused, as []string would take them for none and ""
	err = json.Unmarshal(out.Bytes(), &values)
	rows := make([]string, len(values))
	for i, v := range values {
		if s, ok := v.(string); ok {
			rows[i] = s
		} else if err == nil {
			err = fmt.Errorf("row %d is %v", i, v)
		}
	}
	if err == nil && values == nil {
		err = fmt.Errorf("it returned %s", bytes.TrimSpace(out.Bytes()))
	}
	if err != nil {
		fmt.Fprintf(log, "Starlark pre-script %s: transform returned the wrong type of value, want a list of strings: %v\n", script, err)
		return failed(PreScriptExit, 1)
	}
	if err := os.WriteFile(staged, []byte(strings.Join(append(rows, ""), "\n")), 0o644); err != nil {
		return failed(PreScriptStage, 0)
	}
	return PreScriptResult{OK: true, Path: staged}
}
