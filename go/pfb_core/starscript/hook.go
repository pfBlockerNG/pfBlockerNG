package starscript

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

const (
	runGrace    = 5 * time.Second // run(): between TERM to the program's group and KILL
	httpBodyCap = 16 << 20        // http: the most of a response body a hook gets
	defaultRun  = 60              // run()'s timeout, in seconds, as a hook's own
	defaultHTTP = 30              // http's timeout, in seconds
)

// Context is a hook's ctx: each PFB_<NAME> entry of environ as the key name in lower case, typed: the flags as bools, the
// changed alias and group lists as lists of strings, the rest as strings.
func Context(environ []string) *starlark.Dict {
	ctx := starlark.NewDict(0)
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if name, found := strings.CutPrefix(name, "PFB_"); ok && found {
			key := strings.ToLower(name)
			var v starlark.Value = starlark.String(value)
			switch key {
			case "post_install", "pre_uninstall", "ip_changed", "dnsbl_changed":
				v = starlark.Bool(value == "1")
			case "changed_ip_aliases", "changed_dnsbl_groups":
				var rows []starlark.Value
				for _, f := range strings.Fields(value) {
					rows = append(rows, starlark.String(f))
				}
				v = starlark.NewList(rows)
			}
			_ = ctx.SetKey(starlark.String(key), v)
		}
	}
	return ctx
}

// hookBuiltins is what a hook sees besides Starlark's universe: every script's builtins, run() and http.
func hookBuiltins() starlark.StringDict {
	d := maps.Clone(predeclared)
	d["run"] = starlark.NewBuiltin("run", run)
	d["http"] = &starlarkstruct.Module{Name: "http", Members: starlark.StringDict{
		"get":  starlark.NewBuiltin("http.get", httpCall),
		"post": starlark.NewBuiltin("http.post", httpCall),
	}}
	return d
}

// seconds reads a timeout in seconds, int or float, above 0.
func seconds(name string, v starlark.Value) (time.Duration, error) {
	f, ok := starlark.AsFloat(v)
	if !ok || f <= 0 {
		return 0, fmt.Errorf("%s: timeout must be a number of seconds above 0", name)
	}
	return time.Duration(f * float64(time.Second)), nil
}

func result(status int, key, value string) *starlark.Dict {
	d := starlark.NewDict(2)
	_ = d.SetKey(starlark.String("status"), starlark.MakeInt(status))
	_ = d.SetKey(starlark.String(key), starlark.String(value))
	return d
}

// run is run(argv, timeout=60): argv[0] run directly, never through a shell, in a process group of its own that gets TERM at
// the timeout and KILL runGrace later. It returns {"status", "output"}: stdout and stderr together; the status is 128+n for
// signal n, 127 for a program that does not exist, 126 for one that cannot start, -1 for one its timeout ended.
func run(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var list *starlark.List
	var limit starlark.Value = starlark.MakeInt(defaultRun)
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "argv", &list, "timeout?", &limit); err != nil {
		return nil, err
	}
	timeout, err := seconds(b.Name(), limit)
	if err != nil {
		return nil, err
	}
	argv := make([]string, list.Len())
	for i := range argv {
		s, ok := starlark.AsString(list.Index(i))
		if !ok {
			return nil, fmt.Errorf("%s: argv[%d] is %s, want a string", b.Name(), i, list.Index(i).Type())
		}
		argv[i] = s
	}
	if len(argv) == 0 {
		return nil, errors.New("run: argv is empty")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = runGrace + time.Second // a detached descendant holding the output open does not hold the call
	o := process.Run(ctx, cmd, runGrace)
	err = errors.Join(o.CommandErr, o.Interrupted, o.WatchdogErr)
	var exit *exec.ExitError
	status := 0
	switch {
	case o.Interrupted == nil && o.WatchdogErr == nil && (o.CommandErr == nil || errors.Is(o.CommandErr, exec.ErrWaitDelay)):
	case ctx.Err() != nil:
		status = -1
	case errors.As(err, &exit):
		status = exit.ExitCode()
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			status = 128 + int(ws.Signal())
		}
	case errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.ENOEXEC):
		status = 126
	default:
		status = 127
	}
	return result(status, "output", out.String()), nil
}

// httpCall is http.get(url, headers={}, timeout=30) and http.post(url, body, headers={}, timeout=30). It returns {"status",
// "body"}, the body cut at httpBodyCap bytes; a request that gets no response fails the script.
func httpCall(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var url, body string
	var headers *starlark.Dict
	var limit starlark.Value = starlark.MakeInt(defaultHTTP)
	method, params := http.MethodGet, []any{"url", &url, "headers?", &headers, "timeout?", &limit}
	if b.Name() == "http.post" {
		method, params = http.MethodPost, []any{"url", &url, "body", &body, "headers?", &headers, "timeout?", &limit}
	}
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, params...); err != nil {
		return nil, err
	}
	timeout, err := seconds(b.Name(), limit)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", b.Name(), err)
	}
	if headers != nil {
		for _, item := range headers.Items() {
			k, ok1 := starlark.AsString(item[0])
			v, ok2 := starlark.AsString(item[1])
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("%s: headers must map strings to strings", b.Name())
			}
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", b.Name(), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, httpBodyCap))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", b.Name(), err)
	}
	return result(resp.StatusCode, "body", string(data)), nil
}
