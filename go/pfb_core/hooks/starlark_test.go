//go:build linux || freebsd

package hooks_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks/hookstest"

	_ "github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse" // this test binary is the --star-script child, as pfb-core is
)

// starHook runs the one .star hook body as hook_<when>_t.star with timeout seconds (0: the default) and returns the log.
func starHook(t *testing.T, when, body string, timeout int64, c hooks.Context) string {
	t.Helper()
	dir := t.TempDir()
	name := "hook_" + when + "_t.star"
	writeFile(t, filepath.Join(dir, name), body, 0o644)
	var log bytes.Buffer
	hooks.Runner{Dir: dir, Log: &log, Grace: time.Second}.Run(context.Background(), when,
		[]hooks.Hook{{When: when, Script: name, Enabled: true, Timeout: timeout}}, c)
	return log.String()
}

// heldService is a web service that keeps each request waiting until the test closes answer. gone says that a request's client closed
// its connection, which a hook's process that waits for the answer does only by its end.
type heldService struct {
	url         string
	asked, gone chan struct{}
	answer      chan struct{}
}

func newHeldService(t *testing.T) heldService {
	t.Helper()
	s := heldService{asked: make(chan struct{}, 1), gone: make(chan struct{}, 1), answer: make(chan struct{})}
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		s.asked <- struct{}{}
		select {
		case <-r.Context().Done():
			s.gone <- struct{}{}
		case <-s.answer:
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); srv.Close() })
	s.url = srv.URL
	return s
}

// hook is a .star hook that waits for the service's answer.
func (s heldService) hook() string {
	return fmt.Sprintf("def hook(ctx):\n    http.get(%q, timeout = 3600)\n", s.url)
}

// awaitEvent waits for c; the cap only fails a hung test.
func awaitEvent(t *testing.T, what string, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(hang):
		t.Fatalf("hung: %s", what)
	}
}

// A .star hook is a hook like a shell one: its hook(ctx) gets the PFB_* context as a dict of typed values (flags as bools,
// the changed lists as lists), print() reaches the hook's log, and a failing script is logged as a non-zero exit while the
// run goes on.
func TestAStarlarkHookGetsTheContextAsTypedValues(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	log := starHook(t, "post", `
def hook(ctx):
    print("when=%s trigger=%s op=%r install=%r uninstall=%r ip=%r dnsbl=%r aliases=%r groups=%r status=%s" % (
        ctx["when"], ctx["trigger"], ctx["pkg_op"], ctx["post_install"], ctx["pre_uninstall"], ctx["ip_changed"],
        ctx["dnsbl_changed"], ctx["changed_ip_aliases"], ctx["changed_dnsbl_groups"], ctx["status"]))
`, 0, hooks.Context{Lifecycle: "install", PkgOp: "upgrade", Vars: map[string]string{"TRIGGER": "cron", "IP_CHANGED": "1",
		"DNSBL_CHANGED": "0", "CHANGED_IP_ALIASES": "pfB_a pfB_b", "CHANGED_DNSBL_GROUPS": "", "STATUS": "ok"}})
	want := `when=post trigger=cron op="upgrade" install=True uninstall=False ip=True dnsbl=False aliases=["pfB_a", "pfB_b"] groups=[] status=ok`
	if !strings.Contains(log, want) || !strings.Contains(log, "post #0 completed") {
		t.Fatalf("log:\n%s\nwant the line %q and the hook completed", log, want)
	}

	// A pre hook gets only what a pre hook gets: nothing has changed yet. A hook without credential sets has them empty (issue #5490).
	log = starHook(t, "pre", "def hook(ctx):\n    print(sorted(ctx.keys()), ctx[\"secrets\"])\n", 0, hooks.Context{Vars: map[string]string{"TRIGGER": "update"}})
	if want := `["pkg_op", "post_install", "pre_uninstall", "secrets", "trigger", "when"] {}`; !strings.Contains(log, want) {
		t.Fatalf("pre hook log:\n%s\nwant the keys %s", log, want)
	}

	log = starHook(t, "pre", "def hook(ctx):\n    fail(\"webhook refused\")\n", 0, hooks.Context{})
	if !strings.Contains(log, "webhook refused") || !strings.Contains(log, "exited non-zero [ 1 ]; continuing") {
		t.Fatalf("failing hook log:\n%s\nwant the error and a non-zero exit", log)
	}
}

// http.get and http.post reach a web service with the given headers and body and return the status and body. json and csv are there too.
func TestAStarlarkHookCallsWebServices(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "%s %s token=%s body=%s", r.Method, r.URL.Path, r.Header.Get("X-Token"), body)
	}))
	defer srv.Close()
	log := starHook(t, "post", fmt.Sprintf(`
def hook(ctx):
    r = http.get("%[1]s/status", headers = {"X-Token": "t1"})
    print("get %%d %%s" %% (r["status"], r["body"]))
    r = http.post("%[1]s/notify", json.encode({"trigger": ctx["trigger"]}), headers = {"X-Token": "t2"})
    print("post %%d %%s" %% (r["status"], r["body"]))
    print("row", csv.read_row('1,"a,b"'))
`, srv.URL), 0, hooks.Context{Vars: map[string]string{"TRIGGER": "cron"}})
	for _, want := range []string{"get 202 GET /status token=t1 body=", `post 202 POST /notify token=t2 body={"trigger":"cron"}`, `row ["1", "a,b"]`} {
		if !strings.Contains(log, want) {
			t.Errorf("log:\n%s\nwant %q", log, want)
		}
	}
}

// WHEN a service does not answer within a request's timeout, THEN the request fails the hook, long before the hook's own timeout. A
// timeout that is no time is refused.
func TestAStarlarkHooksRequestEndsAtItsTimeout(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	s := newHeldService(t)
	for timeout, want := range map[string]string{"0.2": "context deadline exceeded", "0": "http.get: timeout must be a number of seconds above 0"} {
		log := starHook(t, "pre", fmt.Sprintf("def hook(ctx):\n    http.get(%q, timeout = %s)\n", s.url, timeout), 0, hooks.Context{})
		if !strings.Contains(log, want) || !strings.Contains(log, "exited non-zero [ 1 ]; continuing") {
			t.Errorf("timeout %s, log:\n%s\nwant %q and a non-zero exit", timeout, log, want)
		}
	}
}

// A .star hook is bounded by its own timeout as a shell hook is: the child running it is killed, and the run goes on.
func TestAStarlarkHookIsKilledAtItsTimeout(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	log := starHook(t, "pre", newHeldService(t).hook()+"    print(\"not reached\")\n", 1, hooks.Context{})
	if !strings.Contains(log, "TIMED OUT after 1s (killed); continuing") || strings.Contains(log, "not reached") {
		t.Fatalf("log:\n%s\nwant the hook timed out and killed", log)
	}
}

// A .star hook starts no program (issue #5715). WHEN a hook, or a file it loads, names run(), which it had, THEN it fails before
// hook(ctx) runs and its log says that run() was removed and what can start programs instead. A script's own run() is not touched.
func TestAStarlarkHookThatNamesRunIsToldItWasRemoved(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	const calls = "print(\"early\")\n\ndef hook(ctx):\n    run([\"/bin/echo\", \"x\"])\n"
	for _, c := range []struct {
		name, hook, lib string
		removed         bool
	}{
		{"the hook", calls, "", true},
		{"after another undefined name", "def hook(ctx):\n    gone()\n    run([])\n", "", true},
		{"beside a name like it", "def ran():\n    pass\n\n" + calls, "", true},
		{"a file it loads", "load(\"lib.star\", \"restart\")\n\ndef hook(ctx):\n    restart()\n", "def restart():\n    run([])\n", true},
		{"its own run()", "def run(argv):\n    print(\"own \" + argv[0])\n\ndef hook(ctx):\n    run([\"x\"])\n", "", false},
		{"another undefined name", "def hook(ctx):\n    gone()\n", "", false},
		{"a name that starts with run", "def hook(ctx):\n    runner()\n", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "hook_pre_t.star"), c.hook, 0o644)
			writeFile(t, filepath.Join(dir, "lib.star"), c.lib, 0o644)
			var out bytes.Buffer
			hooks.Runner{Dir: dir, Log: &out, Grace: time.Second}.Run(context.Background(), "pre", pre("hook_pre_t.star"), hooks.Context{})
			log := out.String()
			const removed = "run() was removed: a Starlark hook starts no programs. Where the platform runs them, a shell or Python hook can.\n"
			if strings.Contains(log, removed) != c.removed || strings.Contains(log, "early") {
				t.Errorf("log:\n%s\nwant %q in it: %v, and nothing run before it", log, removed, c.removed)
			}
			if own := strings.Contains(log, "own x\n[ pfB Hook ] pre #0 completed\n"); own != (c.name == "its own run()") {
				t.Errorf("log:\n%s\nthe script's own run() ran: %v", log, own)
			}
			if failed := strings.Contains(log, "exited non-zero [ 1 ]; continuing"); failed != (c.name != "its own run()") {
				t.Errorf("log:\n%s\nfailed: %v", log, failed)
			}
		})
	}
}
