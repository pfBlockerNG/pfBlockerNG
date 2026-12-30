package starscript

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

// redirectServices is an HTTPS and an HTTP web service that hooks trust. Each answers /to?<status>&<address> with that redirect,
// /loop with a redirect to itself, and anything else with what it was asked. asked counts the requests of both, plain the HTTP one's.
func redirectServices(t *testing.T) (secure, clear string, asked, plain *atomic.Int32) {
	t.Helper()
	asked, plain = new(atomic.Int32), new(atomic.Int32)
	answer := func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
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
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s token=%s body=%s referer=%s", r.Method, scheme, r.Header.Get("X-Token"), body, r.Referer())
	}
	https, http1 := httptest.NewTLSServer(http.HandlerFunc(answer)), httptest.NewServer(http.HandlerFunc(answer))
	prior := http.DefaultTransport
	http.DefaultTransport = https.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = prior; https.Close(); http1.Close() })
	return https.URL, http1.URL, asked, plain
}

// ask runs a hook's http.get or http.post of url with a secret header and the more arguments, and returns the body it gets.
func ask(t *testing.T, method, url, more string) (string, error) {
	t.Helper()
	payload := ""
	if method == "post" {
		payload = `, "secret"`
	}
	call := fmt.Sprintf(`http.%s(%q%s, {"X-Token": "t1"}, 30%s)["body"]`, method, url, payload, more)
	v, err := starlark.EvalOptions(new(syntax.FileOptions), new(starlark.Thread), "hook.star", call, hookBuiltins())
	if err != nil {
		return "", err
	}
	body, _ := starlark.AsString(v)
	return body, nil
}

const follow = ", follow_redirects = True"

// Issue #5835: a hook that does not ask to follow redirects follows none: the address it is sent to is asked nothing, and the hook
// fails with the option to give. The error does not hold that address, which the service can have put a token of its own in.
func TestAHooksRequestFollowsNoRedirectUnlessAsked(t *testing.T) {
	secure, clear, asked, _ := redirectServices(t)
	for _, method := range []string{"get", "post"} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			for _, c := range [][2]string{{secure, secure}, {clear, clear}, {clear, secure}} {
				url := fmt.Sprintf("%s/to?%d&%s/end", c[0], status, c[1])
				body, err := ask(t, method, url, "")
				if err == nil || !strings.Contains(err.Error(), "give follow_redirects = True to follow it") || strings.Contains(err.Error(), "/end") {
					t.Errorf("http.%s %s: body %q, error %v, want the option named and not the address", method, url, body, err)
				}
				if n := asked.Swap(0); n != 1 {
					t.Errorf("http.%s %s: %d requests, want the first alone", method, url, n)
				}
			}
		}
	}
}

// Issue #5835: a hook's request never leaves HTTPS for HTTP, also when it began on HTTP and when the hook asks to follow redirects:
// the HTTP service is not asked again, and the hook fails with the reason.
func TestAHooksRequestIsNotRedirectedFromHTTPSToHTTP(t *testing.T) {
	secure, clear, _, plain := redirectServices(t)
	for _, method := range []string{"get", "post"} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			direct := fmt.Sprintf("%s/to?%d&%s/end", secure, status, clear)
			for url, want := range map[string]int32{direct: 0, fmt.Sprintf("%s/to?%d&%s", clear, status, direct): 1} {
				body, err := ask(t, method, url, follow)
				if err == nil || !strings.Contains(err.Error(), "redirect from HTTPS to HTTP") || strings.Contains(err.Error(), "/end") {
					t.Errorf("http.%s %s: body %q, error %v, want the redirect refused and not the address", method, url, body, err)
				}
				if n := plain.Swap(0); n != want {
					t.Errorf("http.%s %s: the HTTP service was asked %d times, want %d", method, url, n, want)
				}
			}
		}
	}
}

// Issue #5835: a hook that does not ask to follow redirects is told why one from HTTPS to HTTP fails, not to give an option that
// would not help.
func TestAHookIsNotToldToFollowARedirectFromHTTPSToHTTP(t *testing.T) {
	secure, clear, _, plain := redirectServices(t)
	_, err := ask(t, "get", fmt.Sprintf("%s/to?302&%s/end", secure, clear), "")
	if err == nil || !strings.Contains(err.Error(), "redirect from HTTPS to HTTP") || plain.Load() != 0 {
		t.Errorf("error %v, the HTTP service was asked %d times, want the redirect refused for its reason", err, plain.Load())
	}
}

// Issue #5835: a Referer the hook gives is a header like any other: a followed redirect keeps it.
func TestAHooksOwnRefererIsKept(t *testing.T) {
	secure, _, _, _ := redirectServices(t)
	call := fmt.Sprintf(`http.get("%[1]s/to?302&%[1]s/end", headers = {"Referer": "https://portal.test/"}, follow_redirects = True)["body"]`, secure)
	v, err := starlark.EvalOptions(new(syntax.FileOptions), new(starlark.Thread), "hook.star", call, hookBuiltins())
	if err != nil || !strings.Contains(v.String(), "referer=https://portal.test/") {
		t.Errorf("body %v, error %v, want the hook's Referer", v, err)
	}
}

// Issue #5835: a hook that asks to follow redirects follows every other one, 10 requests at most. The address it is sent to gets the
// hook's header, and the body where the status keeps it, but not the address before it, which can hold a secret.
func TestAHooksRequestFollowsRedirectsWhenAsked(t *testing.T) {
	secure, clear, asked, _ := redirectServices(t)
	for _, c := range []struct {
		method   string
		status   int
		from, to string
		want     string
	}{
		{"get", 301, secure, secure, "GET https token=t1 body= referer="},
		{"get", 302, secure, secure, "GET https token=t1 body= referer="},
		{"get", 302, clear, secure, "GET https token=t1 body= referer="},
		{"get", 302, clear, clear, "GET http token=t1 body= referer="},
		{"post", 303, secure, secure, "GET https token=t1 body= referer="},
		{"post", 307, secure, secure, "POST https token=t1 body=secret referer="},
		{"post", 308, secure, secure, "POST https token=t1 body=secret referer="},
	} {
		url := fmt.Sprintf("%s/to?%d&%s/end", c.from, c.status, c.to)
		if body, err := ask(t, c.method, url, follow); err != nil || body != c.want {
			t.Errorf("http.%s %s: body %q, error %v, want %q", c.method, url, body, err, c.want)
		}
	}
	asked.Store(0)
	if _, err := ask(t, "get", secure+"/loop", follow); err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") || strings.Contains(err.Error(), "/loop") || asked.Load() != 10 {
		t.Errorf("a redirect loop: %d requests, error %v, want it stopped after 10", asked.Load(), err)
	}
}

// Issue #5836: a Host header the hook gives, in any case, is the request's host, so that a web service behind a reverse proxy can be
// asked by the proxy's address. Without one the host is the address's. A redirect to a full address does not carry it.
func TestAHooksHostHeaderIsTheRequestsHost(t *testing.T) {
	host := func(w http.ResponseWriter, r *http.Request) {
		if to := r.URL.Query().Get("to"); to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
			return
		}
		fmt.Fprint(w, r.Host)
	}
	first, second := httptest.NewServer(http.HandlerFunc(host)), httptest.NewServer(http.HandlerFunc(host))
	t.Cleanup(func() { first.Close(); second.Close() })
	address := func(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "http://") }
	for call, want := range map[string]string{
		fmt.Sprintf(`http.get(%q, {"Host": "hooks.lan"})`, first.URL):                                                   "hooks.lan",
		fmt.Sprintf(`http.post(%q, "", {"host": "hooks.lan"})`, first.URL):                                              "hooks.lan",
		fmt.Sprintf(`http.get(%q, {"X-Token": "t1"})`, first.URL):                                                       address(first),
		fmt.Sprintf(`http.get("%s/?to=/end", {"Host": "hooks.lan"}, follow_redirects = True)`, first.URL):               "hooks.lan",
		fmt.Sprintf(`http.get("%s/?to=%s/end", {"Host": "hooks.lan"}, follow_redirects = True)`, first.URL, second.URL): address(second),
	} {
		v, err := starlark.EvalOptions(new(syntax.FileOptions), new(starlark.Thread), "hook.star", call+`["body"]`, hookBuiltins())
		if got, _ := starlark.AsString(v); err != nil || got != want {
			t.Errorf("%s: host %q, error %v, want %q", call, got, err, want)
		}
	}
}

// Issue #5836: a Host header that cannot be a host, a URL for one, fails the script: Go would send an empty one and say nothing.
func TestAHooksHostHeaderThatIsNoHostFails(t *testing.T) {
	asked := new(atomic.Int32)
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	t.Cleanup(s.Close)
	for _, host := range []string{"http://hooks.lan", "hooks.lan/", "hooks.lan "} {
		_, err := starlark.EvalOptions(new(syntax.FileOptions), new(starlark.Thread), "hook.star", fmt.Sprintf(`http.get(%q, {"Host": %q})`, s.URL, host), hookBuiltins())
		if err == nil || !strings.Contains(err.Error(), "the Host header must be a host name") || asked.Swap(0) != 0 {
			t.Errorf("Host %q: error %v, want it refused before a request", host, err)
		}
	}
}
