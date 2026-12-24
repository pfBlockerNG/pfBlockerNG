package starscript

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.starlark.net/starlark"
)

// redirectServices is an HTTPS and an HTTP web service that hooks trust. Each answers /to?<status>&<address> with that redirect,
// /loop with a redirect to itself, and anything else with its scheme. plain counts what the HTTP one was asked.
func redirectServices(t *testing.T) (secure, clear string, plain *atomic.Int32) {
	t.Helper()
	plain = new(atomic.Int32)
	answer := func(w http.ResponseWriter, r *http.Request) {
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
			plain.Add(1)
		}
		var status int
		var to string
		if _, err := fmt.Sscanf(r.URL.RawQuery, "%d&%s", &status, &to); err == nil {
			w.Header().Set("Location", to)
			w.WriteHeader(status)
			return
		}
		if r.URL.Path == "/loop" {
			http.Redirect(w, r, "/loop", http.StatusFound)
			return
		}
		fmt.Fprintf(w, "%s %s token=%s", r.Method, scheme, r.Header.Get("X-Token"))
	}
	https, http1 := httptest.NewTLSServer(http.HandlerFunc(answer)), httptest.NewServer(http.HandlerFunc(answer))
	prior := http.DefaultTransport
	http.DefaultTransport = https.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = prior; https.Close(); http1.Close() })
	return https.URL, http1.URL, plain
}

// ask runs a hook's http.get or http.post of url with a secret header and the more arguments, and returns the body it gets.
func ask(t *testing.T, method, url, more string) (string, error) {
	t.Helper()
	call := fmt.Sprintf(`http.%s(%q, headers = {"X-Token": "t1"}%s)["body"]`, method, url, more)
	if method == "post" {
		call = fmt.Sprintf(`http.post(%q, "secret", headers = {"X-Token": "t1"}%s)["body"]`, url, more)
	}
	v, err := starlark.Eval(new(starlark.Thread), "hook.star", call, hookBuiltins())
	if err != nil {
		return "", err
	}
	body, _ := starlark.AsString(v)
	return body, nil
}

const follow = ", follow_redirects = True"

// Issue #5835: a hook that does not ask to follow redirects follows none: the address it is sent to is asked nothing, and the hook
// fails with the option to give.
func TestAHooksRequestFollowsNoRedirectUnlessAsked(t *testing.T) {
	_, clear, plain := redirectServices(t)
	for _, method := range []string{"get", "post"} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			for _, more := range []string{"", ", follow_redirects = False"} {
				url := fmt.Sprintf("%s/to?%d&%s/end", clear, status, clear)
				body, err := ask(t, method, url, more)
				if err == nil || !strings.Contains(err.Error(), "give follow_redirects = True to follow it") {
					t.Errorf("http.%s %s%s: body %q, error %v, want the option named", method, url, more, body, err)
				}
				if n := plain.Swap(0); n != 1 {
					t.Errorf("http.%s %s%s: %d requests, want the first alone", method, url, more, n)
				}
			}
		}
	}
}

// Issue #5835: a hook's request never leaves HTTPS for HTTP, at the first redirect or a later one, also when the hook asks to follow
// redirects: the HTTP service is asked nothing, and the hook fails with the reason.
func TestAHooksRequestIsNotRedirectedFromHTTPSToHTTP(t *testing.T) {
	secure, clear, plain := redirectServices(t)
	for _, method := range []string{"get", "post"} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			direct := fmt.Sprintf("%s/to?%d&%s/end", secure, status, clear)
			for _, url := range []string{direct, fmt.Sprintf("%s/to?%d&%s", secure, status, direct)} {
				body, err := ask(t, method, url, follow)
				if err == nil || !strings.Contains(err.Error(), "redirect from HTTPS to HTTP") {
					t.Errorf("http.%s %s: body %q, error %v, want the redirect refused", method, url, body, err)
				}
				if n := plain.Swap(0); n != 0 {
					t.Errorf("http.%s %s: the HTTP service was asked %d times, want 0", method, url, n)
				}
			}
		}
	}
}

// Issue #5835: a hook that asks to follow redirects follows every other one, and a loop of them still ends.
func TestAHooksRequestFollowsRedirectsWhenAsked(t *testing.T) {
	secure, clear, _ := redirectServices(t)
	for name, c := range map[string]struct{ from, to, want string }{
		"HTTPS to HTTPS": {secure, secure, "GET https token=t1"},
		"HTTP to HTTPS":  {clear, secure, "GET https token=t1"},
		"HTTP to HTTP":   {clear, clear, "GET http token=t1"},
	} {
		if body, err := ask(t, "get", fmt.Sprintf("%s/to?302&%s/end", c.from, c.to), follow); err != nil || body != c.want {
			t.Errorf("%s: body %q, error %v, want %q", name, body, err, c.want)
		}
	}
	if _, err := ask(t, "get", secure+"/loop", follow); err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") {
		t.Errorf("a redirect loop: error %v, want it stopped after 10 redirects", err)
	}
}
