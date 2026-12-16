//go:build linux || freebsd

package hooks_test

import (
	"bytes"
	"context"
	"net"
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
)

// On the Outpost's link a hook runs as the Outpost's hook job, by name, with the hook's PFB_* environment, with or without
// a lock to keep (Runner.Hold); its output reaches the log as before.
func TestAHookOnTheLinkRunsAsTheOutpostsHookJob(t *testing.T) {
	got := make(chan link.Job, 2)
	core := linktest.Outpost(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		got <- j
		_, _ = files[1].Write([]byte("from the outpost\n"))
		return link.Outcome{}
	}, nil)
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil) })
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hook_pre_a.sh"), "#!/bin/sh\necho ran here\n", 0o755)
	hold, err := os.Create(filepath.Join(dir, "hold.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	for _, h := range []*os.File{nil, hold} {
		var log bytes.Buffer
		hooks.Runner{Dir: dir, Log: &log, Grace: time.Second, Hold: h}.Run(context.Background(), "pre", pre("hook_pre_a.sh"),
			hooks.Context{Vars: map[string]string{"trigger": "cron"}})
		var j link.Job
		select {
		case j = <-got:
		case <-time.After(hang):
			t.Fatalf("hold %v: STUCK: no hook job reached the Outpost; log %q", h != nil, log.String())
		}
		if j.Name != "hook" || !slices.Equal(j.Args, []string{"pre", "hook_pre_a.sh"}) || !slices.Contains(j.Env, "PFB_TRIGGER=cron") {
			t.Errorf("hold %v: job %+v, want the hook job for hook_pre_a.sh with PFB_TRIGGER", h != nil, j)
		}
		if !strings.Contains(log.String(), "from the outpost") || strings.Contains(log.String(), "ran here") {
			t.Errorf("hold %v: log %q, want the job's output and the hook never run by Core", h != nil, log.String())
		}
	}
}
