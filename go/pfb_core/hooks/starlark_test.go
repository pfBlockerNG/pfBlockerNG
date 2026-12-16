//go:build linux || freebsd

package hooks_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"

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

// A .star hook is a hook like a shell one: its hook(ctx) gets the PFB_* context as a dict of typed values (flags as bools,
// the changed lists as lists), print() reaches the hook's log, and a failing script is logged as a non-zero exit while the
// run goes on.
func TestAStarlarkHookGetsTheContextAsTypedValues(t *testing.T) {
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

	// A pre hook gets only what a pre hook gets: nothing has changed yet.
	log = starHook(t, "pre", "def hook(ctx):\n    print(sorted(ctx.keys()))\n", 0, hooks.Context{Vars: map[string]string{"TRIGGER": "update"}})
	if want := `["pkg_op", "post_install", "pre_uninstall", "trigger", "when"]`; !strings.Contains(log, want) {
		t.Fatalf("pre hook log:\n%s\nwant the keys %s", log, want)
	}

	log = starHook(t, "pre", "def hook(ctx):\n    fail(\"webhook refused\")\n", 0, hooks.Context{})
	if !strings.Contains(log, "webhook refused") || !strings.Contains(log, "exited non-zero [ 1 ]; continuing") {
		t.Fatalf("failing hook log:\n%s\nwant the error and a non-zero exit", log)
	}
}

// run(argv, timeout) runs a program directly, never through a shell, and returns its status and combined output; a program
// that outlives its timeout is killed and has status -1.
func TestAStarlarkHookRunsProgramsDirectly(t *testing.T) {
	log := starHook(t, "pre", `
def hook(ctx):
    r = run(["/bin/sh", "-c", "echo out; echo err >&2; exit 3"])
    print("status=%d output=%r" % (r["status"], r["output"]))
    r = run(["/bin/echo", "$HOME", ";", "id"])
    print("literal=%r" % r["output"])
    r = run(["/bin/sleep", "30"], timeout = 0.2)
    print("killed=%d" % r["status"])
`, 0, hooks.Context{})
	for _, want := range []string{`status=3 output="out\nerr\n"`, `literal="$HOME ; id\n"`, "killed=-1", "pre #0 completed"} {
		if !strings.Contains(log, want) {
			t.Errorf("log:\n%s\nwant %q", log, want)
		}
	}
}

// http.get and http.post reach a web service with the given headers and body and return the status and body.
func TestAStarlarkHookCallsWebServices(t *testing.T) {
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
`, srv.URL), 0, hooks.Context{Vars: map[string]string{"TRIGGER": "cron"}})
	for _, want := range []string{"get 202 GET /status token=t1 body=", `post 202 POST /notify token=t2 body={"trigger":"cron"}`} {
		if !strings.Contains(log, want) {
			t.Errorf("log:\n%s\nwant %q", log, want)
		}
	}
}

// A .star hook is bounded by its own timeout as a shell hook is: the child running it is killed, and the run goes on.
func TestAStarlarkHookIsKilledAtItsTimeout(t *testing.T) {
	log := starHook(t, "pre", "def hook(ctx):\n    run([\"/bin/sleep\", \"30\"], timeout = 60)\n    print(\"not reached\")\n", 1,
		hooks.Context{})
	if !strings.Contains(log, "TIMED OUT after 1s (killed); continuing") || strings.Contains(log, "not reached") {
		t.Fatalf("log:\n%s\nwant the hook timed out and killed", log)
	}
}

// On the Outpost's link a .star hook is the Outpost's hook job, by name, as a shell hook is: Core never runs it itself.
func TestAStarlarkHookOnTheLinkRunsAsTheOutpostsHookJob(t *testing.T) {
	got := make(chan link.Job, 1)
	core := linktest.Outpost(t, func(j link.Job, _ *net.UnixConn, _ []*os.File) link.Outcome {
		got <- j
		return link.Outcome{}
	}, nil)
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil) })
	log := starHook(t, "pre", "def hook(ctx):\n    print(\"ran in core\")\n", 0, hooks.Context{Vars: map[string]string{"TRIGGER": "cron"}})
	select {
	case j := <-got:
		if j.Name != "hook" || !slices.Equal(j.Args, []string{"pre", "hook_pre_t.star"}) || !slices.Contains(j.Env, "PFB_TRIGGER=cron") {
			t.Errorf("job %+v, want the hook job for hook_pre_t.star with PFB_TRIGGER", j)
		}
	default:
		t.Fatalf("no hook job reached the Outpost; log %q", log)
	}
	if strings.Contains(log, "ran in core") {
		t.Errorf("log %q: Core ran the hook itself", log)
	}
}
