// Package starscript runs one function of a Starlark script in a pfb-core child process (#4365), for every kind of
// user script: the parent sends a Request on the child's stdin and reads the function's return value, as JSON, on its
// stdout. Its own process lets the caller's runner kill a script at its limit, memory and all.
package starscript

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	starjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
)

// Arg is the argument that makes pfb-core run Main.
const Arg = "--star-script"

// Request is Main's input: Script's function Call applied to Args (a JSON array), with load() of bare .star names
// resolved in Dirs.
type Request struct {
	Script string          `json:"script"`
	Dirs   []string        `json:"dirs,omitempty"`
	Call   string          `json:"call"`
	Args   json.RawMessage `json:"args"`
}

// Resolver finds a bare script name in dirs, as the caller resolves its own scripts.
type Resolver func(name string, dirs []string) (string, bool)

// Main is pfb-core Arg: a Request on stdin, the return value as JSON on stdout, print() and the error on stderr. No file,
// network or process access: json, cidr_aggregate() (ipset.CIDRAggregate) and load(). 0 once answered, 1 otherwise.
func Main(stdin io.Reader, stdout, stderr io.Writer, resolve Resolver) int {
	var req Request
	err := json.NewDecoder(stdin).Decode(&req)
	if err == nil {
		var out string
		if out, err = call(req, stderr, resolve); err == nil {
			_, err = io.WriteString(stdout, out)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "Starlark script %s failed: %v\n", req.Script, err)
		return 1
	}
	return 0
}

// predeclared is what every script sees besides Starlark's universe.
var predeclared = starlark.StringDict{
	"json":           starjson.Module,
	"cidr_aggregate": starlark.NewBuiltin("cidr_aggregate", cidrAggregate),
}

// call runs req and returns the function's value, JSON-encoded.
func call(req Request, log io.Writer, resolve Resolver) (string, error) {
	loaded := map[string]starlark.StringDict{} // nil while a module loads: a cycle
	thread := &starlark.Thread{
		Name:  req.Script,
		Print: func(_ *starlark.Thread, msg string) { fmt.Fprintln(log, msg) },
	}
	opts := &syntax.FileOptions{}
	thread.Load = func(thread *starlark.Thread, module string) (starlark.StringDict, error) {
		if strings.ContainsAny(module, `/\`) || !strings.HasSuffix(module, ".star") {
			return nil, fmt.Errorf("load(%q): only a .star file in the script folders, by bare name", module)
		}
		path, ok := resolve(module, req.Dirs)
		if !ok {
			return nil, fmt.Errorf("load(%q): no such file in the script folders", module)
		}
		if g, ok := loaded[path]; ok {
			if g == nil {
				return nil, fmt.Errorf("load(%q): cycle", module)
			}
			return g, nil
		}
		loaded[path] = nil
		g, err := starlark.ExecFileOptions(opts, thread, path, nil, predeclared)
		if err != nil {
			delete(loaded, path)
			return nil, err
		}
		loaded[path] = g
		return g, nil
	}

	globals, err := starlark.ExecFileOptions(opts, thread, req.Script, nil, predeclared)
	if err != nil {
		return "", err
	}
	fn, ok := globals[req.Call].(starlark.Callable)
	if !ok {
		return "", fmt.Errorf("the script defines no %s()", req.Call)
	}
	v, err := starlark.Call(thread, starjson.Module.Members["decode"], starlark.Tuple{starlark.String(req.Args)}, nil)
	if err != nil {
		return "", err
	}
	list, ok := v.(*starlark.List)
	if !ok {
		return "", errors.New("the request's args are no JSON array")
	}
	args := make(starlark.Tuple, list.Len())
	for i := range args {
		args[i] = list.Index(i)
	}
	if v, err = starlark.Call(thread, fn, args, nil); err != nil {
		return "", err
	}
	out, err := starlark.Call(thread, starjson.Module.Members["encode"], starlark.Tuple{v}, nil)
	if err != nil {
		return "", fmt.Errorf("%s returned %s: %w", req.Call, v.Type(), err)
	}
	return string(out.(starlark.String)), nil
}

// cidrAggregate is cidr_aggregate(rows): rows aggregated as iprange aggregates IPv4 (ipset.CIDRAggregate).
func cidrAggregate(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var in starlark.Iterable
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 1, &in); err != nil {
		return nil, err
	}
	var rows []string
	it := in.Iterate()
	defer it.Done()
	var x starlark.Value
	for it.Next(&x) {
		s, ok := starlark.AsString(x)
		if !ok {
			return nil, fmt.Errorf("%s: got %s, want a string", b.Name(), x.Type())
		}
		rows = append(rows, s)
	}
	var out []starlark.Value
	for _, row := range ipset.CIDRAggregate(strings.Join(rows, "\n")) {
		out = append(out, starlark.String(row))
	}
	return starlark.NewList(out), nil
}
