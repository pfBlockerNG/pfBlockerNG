package feedparse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"go.starlark.net/lib/json"
	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
)

// IsStarScript reports whether the list script at path is a Starlark one, which RunStarPreScript runs (#4365).
func IsStarScript(path string) bool { return strings.HasSuffix(path, ".star") }

// RunStarPreScript is RunPreScript for a Starlark list script, run in-process (#4365): transform(text, family) gets the
// normalized feed and family ("_v4", "_v6" or "dnsbl") and returns the list of strings written to staged, one per row. No
// file, network or process access: json, cidr_aggregate() (ipset.CIDRAggregate) and load() of bare .star names from dirs.
// Any script error is PreScriptExit (status 1), logged; the 300-second limit and ctx end as RunPreScript's reasons.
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
	ctx, cancel := context.WithTimeoutCause(ctx, preScriptTimeout, errScriptTimedOut)
	defer cancel()
	rows, err := starTransform(ctx, script, dirs, string(text), family, log)
	switch {
	case errors.Is(context.Cause(ctx), errScriptTimedOut):
		fmt.Fprintf(log, "Starlark pre-script %s ran past its limit\n", script)
		return failed(PreScriptTimeout, 0)
	case ctx.Err() != nil:
		return failed(PreScriptCancelled, 0)
	case err != nil:
		fmt.Fprintf(log, "Starlark pre-script %s failed: %v\n", script, err)
		return failed(PreScriptExit, 1)
	}
	var out strings.Builder
	for _, row := range rows {
		out.WriteString(row)
		out.WriteByte('\n')
	}
	if err := os.WriteFile(staged, []byte(out.String()), 0o644); err != nil {
		return failed(PreScriptStage, 0)
	}
	return PreScriptResult{OK: true, Path: staged}
}

// starPredeclared is what every list script sees besides Starlark's universe.
var starPredeclared = starlark.StringDict{
	"json":           json.Module,
	"cidr_aggregate": starlark.NewBuiltin("cidr_aggregate", starCIDRAggregate),
}

// starCIDRAggregate is cidr_aggregate(rows): rows aggregated as iprange aggregates IPv4 (ipset.CIDRAggregate).
func starCIDRAggregate(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var in starlark.Iterable
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 1, &in); err != nil {
		return nil, err
	}
	rows, err := starStrings(b.Name(), in)
	if err != nil {
		return nil, err
	}
	var out []starlark.Value
	for _, row := range ipset.CIDRAggregate(strings.Join(rows, "\n")) {
		out = append(out, starlark.String(row))
	}
	return starlark.NewList(out), nil
}

// starStrings is every element of v, each of which must be a string.
func starStrings(what string, v starlark.Iterable) ([]string, error) {
	var rows []string
	it := v.Iterate()
	defer it.Done()
	var x starlark.Value
	for it.Next(&x) {
		s, ok := starlark.AsString(x)
		if !ok {
			return nil, fmt.Errorf("%s: got %s, want a string", what, x.Type())
		}
		rows = append(rows, s)
	}
	return rows, nil
}

// starTransform runs script's transform(text, family) and returns its rows. ctx ending cancels the thread.
func starTransform(ctx context.Context, script string, dirs []string, text, family string, log io.Writer) ([]string, error) {
	loaded := map[string]starlark.StringDict{} // nil while a module loads: a cycle
	thread := &starlark.Thread{
		Name:  script,
		Print: func(_ *starlark.Thread, msg string) { fmt.Fprintln(log, msg) },
	}
	opts := &syntax.FileOptions{}
	thread.Load = func(thread *starlark.Thread, module string) (starlark.StringDict, error) {
		if strings.ContainsAny(module, `/\`) || !IsStarScript(module) {
			return nil, fmt.Errorf("load(%q): only a .star file in the list-script folders, by bare name", module)
		}
		path, ok := ResolveListScript(module, dirs)
		if !ok {
			return nil, fmt.Errorf("load(%q): no such file in the list-script folders", module)
		}
		if g, ok := loaded[path]; ok {
			if g == nil {
				return nil, fmt.Errorf("load(%q): cycle", module)
			}
			return g, nil
		}
		loaded[path] = nil
		g, err := starlark.ExecFileOptions(opts, thread, path, nil, starPredeclared)
		if err != nil {
			delete(loaded, path)
			return nil, err
		}
		loaded[path] = g
		return g, nil
	}
	stop := context.AfterFunc(ctx, func() { thread.Cancel(context.Cause(ctx).Error()) })
	defer stop()

	globals, err := starlark.ExecFileOptions(opts, thread, script, nil, starPredeclared)
	if err != nil {
		return nil, err
	}
	fn, ok := globals["transform"].(starlark.Callable)
	if !ok {
		return nil, errors.New("the script defines no transform(text, family)")
	}
	v, err := starlark.Call(thread, fn, starlark.Tuple{starlark.String(text), starlark.String(family)}, nil)
	if err != nil {
		return nil, err
	}
	list, ok := v.(*starlark.List)
	if !ok {
		return nil, fmt.Errorf("transform returned %s, want a list of strings", v.Type())
	}
	return starStrings("transform", list)
}
