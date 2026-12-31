package update

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks/hookstest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// Scenario (#5107): a platform whose Outpost runs no hook, as the nftables one. The Update runs the .star hook of each fire
// point in Core, from the folder Core was given, with that point's context, and logs why the .sh and .py ones did not run.
func TestAnUpdateRunsItsStarlarkHooksWhereTheOutpostRunsNone(t *testing.T) {
	t.Parallel()
	if hookstest.AsUser(t) {
		return
	}
	fx := newLoopFixture(t)
	const none = "is no Starlark hook"
	var mu sync.Mutex // the fake Outpost answers each job in a goroutine of its own
	var jobs []string
	fx.link = process.NewLink(linktest.Outpost(t, func(j link.Job, c *net.UnixConn, files []*os.File) link.Outcome {
		if j.Name != "hook" {
			return fx.serveHook(j, c, files)
		}
		mu.Lock()
		defer mu.Unlock()
		jobs = append(jobs, strings.Join(j.Args, " "))
		return link.Outcome{Exit: 126, Skipped: none}
	}, nil))
	var rows []any
	for _, when := range []string{"pre", "post"} {
		touch(t, filepath.Join(fx.hooks, "hook_"+when+"_s.star"),
			"def hook(ctx):\n    print(\"star %s %s %s\" % (ctx[\"when\"], ctx[\"trigger\"], ctx.get(\"changed_ip_aliases\")))\n")
		for _, ext := range []string{"star", "sh", "py"} {
			rows = append(rows, map[string]any{"id": strconv.Itoa(len(rows)), "when": when, "script": "hook_" + when + "_s." + ext, "enabled": true})
		}
	}
	fx.settings["hooks"] = map[string]any{"rows": rows}
	fx.reply(t)
	loop := fx.loop()
	loop.HookDir = fx.hooks
	if _, err := fx.runLoop(t, loop, manual()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(fx.log.Name())
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	for _, want := range []string{"\nstar pre update None\n", "\nstar post update [\"pfB_Abuse_v4\"",
		"script 'hook_pre_s.sh' " + none + "; skipping\n", "script 'hook_pre_s.py' " + none + "; skipping\n",
		"script 'hook_post_s.sh' " + none + "; skipping\n", "script 'hook_post_s.py' " + none + "; skipping\n"} {
		if strings.Count(log, want) != 1 {
			t.Errorf("want %q once in the log:\n%s", want, log)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"pre hook_pre_s.sh", "pre hook_pre_s.py", "post hook_post_s.sh", "post hook_post_s.py"}; !slices.Equal(jobs, want) {
		t.Errorf("the Outpost's hook jobs = %q, want %q", jobs, want)
	}
}
