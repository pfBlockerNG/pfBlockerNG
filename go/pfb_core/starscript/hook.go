package starscript

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.starlark.net/resolve"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"golang.org/x/net/http/httpguts"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
)

const (
	httpBodyCap = 16 << 20 // http: the most of a response body a hook gets
	defaultHTTP = 30       // http's timeout, in seconds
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

// hookBuiltins is what a hook sees besides Starlark's universe: every script's builtins and http.
func hookBuiltins() starlark.StringDict {
	d := maps.Clone(predeclared)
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

// removedRun is what to say of err, a hook's error, when the hook or a file it loads names run(), which it had until issue #5715.
func removedRun(err error) string {
	var list resolve.ErrorList
	if errors.As(err, &list) && slices.ContainsFunc(list, func(e resolve.Error) bool {
		return e.Msg == "undefined: run" || strings.HasPrefix(e.Msg, "undefined: run (") // " (did you mean ...?)"
	}) {
		return "\nrun() was removed: a Starlark hook starts no programs. Where the platform runs them, a shell or Python hook can."
	}
	return ""
}

// redirects is the redirect rule of a hook's request, whose address, headers and body can hold a secret: a redirect is followed only
// when the hook asks for it, never from HTTPS to HTTP, and without the Referer Go adds when the hook gave none: the address before it.
func redirects(follow bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		switch {
		case req.URL.Scheme == "http" && via[len(via)-1].URL.Scheme == "https":
			return errors.New("a redirect from HTTPS to HTTP is not followed")
		case !follow:
			return errors.New("the service answered with a redirect: give follow_redirects = True to follow it")
		case len(via) >= 10:
			return errors.New("stopped after 10 redirects")
		}
		if via[0].Header.Get("Referer") == "" {
			req.Header.Del("Referer")
		}
		return nil
	}
}

// httpCall is http.get(url, headers={}, timeout=30, follow_redirects=False) and http.post(url, body, headers={}, timeout=30,
// follow_redirects=False). It returns {"status", "body"}, the body cut at httpBodyCap bytes; a request that gets no response, or a
// redirect it does not follow, fails the script.
func httpCall(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var url, body string
	var headers *starlark.Dict
	var limit starlark.Value = starlark.MakeInt(defaultHTTP)
	var follow bool
	method, params := http.MethodGet, []any{"url", &url}
	if b.Name() == "http.post" {
		method, params = http.MethodPost, append(params, "body", &body)
	}
	params = append(params, "headers?", &headers, "timeout?", &limit, "follow_redirects?", &follow)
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
		req.Host = req.Header.Get("Host")        // Go sends this one and leaves the header out; "" is the address's host
		if !httpguts.ValidHostHeader(req.Host) { // Go would send an empty one
			return nil, fmt.Errorf("%s: the Host header must be a host name, with a port or without", b.Name())
		}
	}
	resp, err := (&http.Client{CheckRedirect: redirects(follow)}).Do(req)
	if err != nil {
		if resp != nil { // redirects refused: the *url.Error holds the new address, in which the service can put a token
			err = errors.Unwrap(err)
		}
		return nil, fmt.Errorf("%s: %w", b.Name(), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, httpBodyCap))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", b.Name(), err)
	}
	d := starlark.NewDict(2)
	_ = d.SetKey(starlark.String("status"), starlark.MakeInt(resp.StatusCode))
	_ = d.SetKey(starlark.String("body"), starlark.String(data))
	return d, nil
}

// maxSecrets is the most a hook's secrets may take on stdin.
const maxSecrets = 1 << 20

// readSecrets reads a hook's secrets, the JSON object Runner.secrets writes, from stdin; nothing is none.
func readSecrets(stdin io.Reader) (map[string]map[string]string, error) {
	data, err := io.ReadAll(io.LimitReader(stdin, maxSecrets+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("the credential sets cannot be read: %w", err)
	case len(data) > maxSecrets:
		return nil, fmt.Errorf("the credential sets are over %d bytes", maxSecrets)
	case len(data) == 0:
		return nil, nil
	}
	var secrets map[string]map[string]string
	if err := json.Unmarshal(data, &secrets); err != nil {
		return nil, fmt.Errorf("the credential sets are not a JSON object of objects of strings: %w", err)
	}
	return secrets, nil
}

// hide is w with each value of secrets, in the forms Core hides (output.HiddenForms), written as [redacted]. A write is one print() or one error, so no value is cut between two.
func hide(w io.Writer, secrets map[string]map[string]string) io.Writer {
	var forms []string
	for _, set := range secrets {
		for _, value := range set {
			forms = append(forms, output.HiddenForms(value)...)
		}
	}
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) }) // the Replacer takes the first that matches
	var pairs []string
	for _, form := range forms {
		pairs = append(pairs, form, "[redacted]")
	}
	return hidden{w, strings.NewReplacer(pairs...)}
}

type hidden struct {
	w    io.Writer
	hide *strings.Replacer
}

func (h hidden) Write(p []byte) (int, error) {
	if _, err := io.WriteString(h.w, h.hide.Replace(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
