// Package starscript runs one function of a Starlark script in a pfb-core child process (#4365), for every kind of
// user script: the parent sends a Request on the child's stdin and reads the function's return value, as JSON, on its
// stdout, or from the Request's Output file. Its own process lets the caller's runner kill a script at its limit, memory
// and all, and a feed's bytes go between files and the script in the child alone, unaltered.
package starscript

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"

	starjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// Arg is the argument that makes pfb-core run Main; Arg HookArg PATH runs the update hook PATH instead of a Request.
const (
	Arg     = "--star-script"
	HookArg = "--hook"
)

// Request is Main's input: Script's function Call applied to Args (a JSON array), with load() of bare .star names
// resolved in Dirs. Input, when set, is a file whose bytes are the first argument, before Args; Output, when set, is the
// file the returned list of strings is written to, one per line, instead of JSON on stdout. Hook (HookArg only) makes it an
// update hook: the one argument is the hook context (Context) with its Secrets, the script also gets http, and its return value
// is dropped.
type Request struct {
	Script string          `json:"script"`
	Dirs   []string        `json:"dirs,omitempty"`
	Call   string          `json:"call"`
	Args   json.RawMessage `json:"args"`
	Input  string          `json:"input,omitempty"`
	Output string          `json:"output,omitempty"`
	// MemoryLimit is the child's memory ceiling in bytes; 0 is childMemoryLimit's default. Core never sets it; the tests do.
	MemoryLimit int64 `json:"memory_limit,omitempty"`
	Hook        bool  `json:"-"`
	// Secrets (HookArg only) are the values of the hook's credential sets, by set and field (issue #5490): ctx["secrets"].
	Secrets map[string]map[string]string `json:"-"`
}

// Resolver finds a bare script name in dirs, as the caller resolves its own scripts.
type Resolver func(name string, dirs []string) (string, bool)

// Main is pfb-core Arg: a Request on stdin, or args HookArg PATH for the hook PATH's hook(ctx), with load() resolved in its
// folder and its Secrets read from stdin, as a JSON object or nothing, and hidden in all it writes (hide); the return value as
// JSON on stdout or in Output, print() and the error on stderr. No file,
// network or process access: json, csv and load(); a hook also gets hookBuiltins. Every
// script runs under the child's memory ceiling (childMemoryLimit), reads at most maxInput of input,
// and decodes JSON only up to maxJSONDepth, maxJSONContainers and maxJSONItems. 0 once answered, 1 otherwise.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer, resolve Resolver) int {
	debug.SetMaxStack(maxChildStack)
	debug.SetGCPercent(25) // 100 lets garbage take as much as the list, on a box whose ceiling has little room beside that (issue #6138)
	var req Request
	var err error
	if len(args) == 2 && args[0] == HookArg {
		req = Request{Script: args[1], Dirs: []string{filepath.Dir(args[1])}, Args: json.RawMessage("[]"), Call: "hook", Hook: true}
		if req.Secrets, err = readSecrets(stdin); len(req.Secrets) > 0 {
			stdout, stderr = hide(stdout, req.Secrets), hide(stderr, req.Secrets)
		}
	} else {
		err = json.NewDecoder(stdin).Decode(&req)
	}
	physical := physicalMemory()
	if req.MemoryLimit <= 0 && physical <= 0 {
		fmt.Fprintf(stderr, "Starlark script %s: the box's physical memory is unknown, so its memory ceiling is %d\n", req.Script, maxChildMemory)
	}
	limitMemory(childMemoryLimit(req.MemoryLimit, physical), req.Script)
	if err == nil {
		var out string
		if out, err = call(req, stderr, resolve); err == nil {
			_, err = io.WriteString(stdout, out)
		}
	}
	if err != nil {
		hint := ""
		if req.Hook {
			hint = removedRun(err)
		}
		fmt.Fprintf(stderr, "Starlark script %s failed: %v%s\n", req.Script, err, hint)
		return 1
	}
	return 0
}

// maxChildStack is how large the goroutine stack of the child may grow, in bytes: the decoders and encoders of the script
// run recursively, a kilobyte of stack to each level of what they read or write, and Go's own bound is a gigabyte. The
// child stops at this one with a fatal error, which fails the stage and keeps the list's last feed.
const maxChildStack = 64 << 20

// maxJSONDepth is how deeply a document json.decode() reads may nest. The decoder recurses without a bound of its own, and
// about a kilobyte of memory goes to each level of a document of nothing but brackets; real feeds nest a handful of levels.
const maxJSONDepth = 100

// maxJSONContainers and maxJSONItems bound what json.decode() builds: the arrays and objects of a document (about 550 bytes
// each) and its values. AWS' ip-ranges.json (2.8 MB, the largest the package reads) has 17,944 containers and 89,709 items,
// so these are 111 and 223 times that, room for a custom script's larger document (250,000 small objects take 170 MB); the
// 1.1 GB that 2,000,000 containers cost is left to the child's memory ceiling.
const (
	maxJSONContainers = 2000000
	maxJSONItems      = 20000000
)

// jsonModule is Starlark's json with decode() refusing a document nested deeper than maxJSONDepth, or holding more containers
// or items than maxJSONContainers and maxJSONItems, before it parses it.
var jsonModule = &starlarkstruct.Module{Name: "json", Members: func() starlark.StringDict {
	members := maps.Clone(starjson.Module.Members)
	decode := starjson.Module.Members["decode"].(*starlark.Builtin)
	members["decode"] = starlark.NewBuiltin("json.decode", func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if len(args) > 0 {
			if text, ok := args[0].(starlark.String); ok {
				if err := jsonRefusal(string(text)); err != nil {
					return nil, fmt.Errorf("json.decode: %w", err)
				}
			}
		}
		return decode.CallInternal(thread, args, kwargs)
	})
	return members
}()}

// jsonRefusal says why text is too big to decode, or nil: it opens more than maxJSONDepth arrays and objects at once, or
// more than maxJSONContainers in all, or holds more than maxJSONItems (an array or object opened, or a comma, which is one
// for each value after the first). The brackets of a string are text. The decoder builds a document of nothing but empty
// objects in about two hundred times its size, so the sizes are bounds on what it builds, not on the text.
func jsonRefusal(text string) error {
	depth, containers, items, inString := 0, 0, 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case inString:
		case c == '[' || c == '{':
			depth++
			containers++
			items++
			switch {
			case depth > maxJSONDepth:
				return fmt.Errorf("document nested deeper than %d levels", maxJSONDepth)
			case containers > maxJSONContainers:
				return fmt.Errorf("more than %d containers (arrays and objects)", maxJSONContainers)
			}
		case c == ']' || c == '}':
			depth = max(depth-1, 0)
		case c == ',':
			items++
		}
		if items > maxJSONItems {
			return fmt.Errorf("more than %d items", maxJSONItems)
		}
	}
	return nil
}

// csvBuffer is the buffer of every csv.read_row() call: a child runs one script on one thread, and one of 4 KB for each row of a list of
// 600,000 is 2.4 GB of garbage.
var csvBuffer = bufio.NewReader(nil)

// csvModule is csv.read_row(line), the fields of one line of CSV as a list of strings, none for an empty one (issue #6138). It takes a
// line and not a document, so that a quote without its end costs a feed one row, which can then have fewer fields.
var csvModule = &starlarkstruct.Module{Name: "csv", Members: starlark.StringDict{
	"read_row": starlark.NewBuiltin("csv.read_row", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var line string
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "line", &line); err != nil {
			return nil, err
		}
		line = strings.TrimSuffix(line, "\n") // an open quote would keep it in the field
		if strings.Contains(line, "\n") {
			return nil, fmt.Errorf("%s: more than one line", b.Name())
		}
		csvBuffer.Reset(strings.NewReader(line))
		defer csvBuffer.Reset(nil) // or it holds the line, and with it the whole list, until the next call
		r := csv.NewReader(csvBuffer)
		r.LazyQuotes = true
		fields, err := r.Read()
		if err != nil && err != io.EOF { // io.EOF is an empty line
			return nil, fmt.Errorf("%s: %w", b.Name(), err)
		}
		row := make([]starlark.Value, len(fields))
		for i, field := range fields {
			row[i] = starlark.String(field)
		}
		return starlark.NewList(row), nil
	}),
}}

// predeclared is what every script sees besides Starlark's universe.
var predeclared = starlark.StringDict{
	"json": jsonModule,
	"csv":  csvModule,
}

// call runs req and returns the function's value, JSON-encoded, or "" once it is written to req.Output.
func call(req Request, log io.Writer, resolve Resolver) (string, error) {
	base := predeclared
	if req.Hook {
		base = hookBuiltins()
	}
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
		g, err := starlark.ExecFileOptions(opts, thread, path, nil, base)
		if err != nil {
			delete(loaded, path)
			return nil, err
		}
		loaded[path] = g
		return g, nil
	}

	globals, err := starlark.ExecFileOptions(opts, thread, req.Script, nil, base)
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
	var args starlark.Tuple
	if req.Hook {
		ctx := Context(os.Environ())
		secrets := starlark.NewDict(len(req.Secrets))
		for _, id := range slices.Sorted(maps.Keys(req.Secrets)) { // a dict keeps the order it is filled in
			fields := req.Secrets[id]
			set := starlark.NewDict(len(fields))
			for _, name := range slices.Sorted(maps.Keys(fields)) {
				_ = set.SetKey(starlark.String(name), starlark.String(fields[name]))
			}
			_ = secrets.SetKey(starlark.String(id), set)
		}
		_ = ctx.SetKey(starlark.String("secrets"), secrets)
		args = append(args, ctx)
	}
	if req.Input != "" {
		text, err := readInput(req.Input, maxInput)
		if err != nil {
			return "", err
		}
		args = append(args, starlark.String(text))
	}
	for i := range list.Len() {
		args = append(args, list.Index(i))
	}
	v, err = starlark.Call(thread, fn, args, nil)
	switch {
	case err != nil:
		return "", err
	case req.Hook:
		return "", nil
	case req.Output != "":
		return "", writeRows(req.Output, req.Call, v)
	}
	out, err := starlark.Call(thread, starjson.Module.Members["encode"], starlark.Tuple{v}, nil)
	if err != nil {
		return "", fmt.Errorf("%s returned %s: %w", req.Call, v.Type(), err)
	}
	return string(out.(starlark.String)), nil
}

// readInput reads the input file, whole, up to ceiling bytes. A larger input fails the call having read at most one byte
// past the ceiling, not the whole file: a file that says it is larger is refused before anything is read or reserved.
func readInput(path string, ceiling int64) (string, error) {
	tooLarge := fmt.Errorf("the input is larger than %d bytes (the ceiling on a script's input), refusing to read it", ceiling)
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var text strings.Builder
	if info, err := f.Stat(); err == nil {
		if info.Size() > ceiling {
			return "", tooLarge
		}
		text.Grow(int(info.Size()) + 1)
	}
	n, err := io.Copy(&text, io.LimitReader(f, ceiling+1))
	if err != nil {
		return "", err
	}
	if n > ceiling {
		return "", tooLarge
	}
	return text.String(), nil
}

// writeRows writes v, which must be a list of strings, to path, one per line.
func writeRows(path, call string, v starlark.Value) error {
	list, ok := v.(*starlark.List)
	if !ok {
		return fmt.Errorf("%s returned the wrong type of value, %s; want a list of strings", call, v.Type())
	}
	size := 0
	for i := range list.Len() {
		row, ok := starlark.AsString(list.Index(i))
		if !ok {
			return fmt.Errorf("%s returned the wrong type of value, %s at row %d; want a list of strings", call, list.Index(i).Type(), i)
		}
		size += len(row) + 1
	}
	out := make([]byte, 0, size) // grown step by step, it would take several times its size of the child's memory
	for i := range list.Len() {
		row, _ := starlark.AsString(list.Index(i))
		out = append(append(out, row...), '\n')
	}
	return os.WriteFile(path, out, 0o644)
}

// maxInput is the most input a script reads: 128 MiB, which is 1.6 times the largest feed the package's catalogue lists once
// unpacked (82 MB). What a script holds for its input depends on its lines: one that returns a row a line held about 9 times
// its input for lines of an address each, so 128 MiB of them fits under the 2 GiB of maxChildMemory, but about 50 times for
// lines of one character, which reach 2 GiB at about 37 MiB. On a box of less than about 4.5 GiB the ceiling is a quarter of
// its memory (childMemoryLimit), so less input fits. Either way the child fails and the list keeps its last feed.
const maxInput = 128 << 20

// maxChildMemory is the most the child's memory ceiling is when the Request sets none: 2 GiB, and a quarter of the box's
// physical memory on a box of less than 8 GiB (childMemoryLimit). The ceiling is a sampled threshold, not a hard limit:
// limitMemory compares what the child holds with it every memoryPoll, so a single large allocation can pass it before the
// child is stopped.
const maxChildMemory = 2 << 30

// physicalMemory is the box's physical memory in bytes (decider.TotalRAM), 0 when unknown; a variable so that a test can
// inject it.
var physicalMemory = func() int64 {
	n, ok := decider.TotalRAM()
	if !ok || n > math.MaxInt64 {
		return 0
	}
	return int64(n)
}

// childMemoryLimit is the ceiling the Request asks for. A value that is not above zero gets the default, a quarter of the
// physical memory (bytes, 0 when unknown) and at most maxChildMemory: a negative one would wrap when compared with the bytes
// the child holds and switch the watch off.
func childMemoryLimit(requested, physical int64) int64 {
	switch {
	case requested > 0:
		return requested
	case physical > 0:
		return min(maxChildMemory, physical/4)
	}
	return maxChildMemory
}
