package main

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// A .star hook is a hook job like a shell one: the Outpost runs Core's own program as the Starlark child on the vetted path,
// with the hook's PFB_* environment, so Core never names what the root child runs; a .star name outside the hook folder is
// refused as any other.
func TestAStarlarkHookJobRunsCoresStarlarkChildOnTheVettedHook(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb-core": "#!/bin/sh\necho \"$0 $* $PFB_TRIGGER\"\n", "hooks/hook_pre_a.star": "def hook(ctx):\n    pass\n"})
	ctrl, out := startJob(t, dir, link.Job{Name: "hook", Args: []string{"pre", "hook_pre_a.star"}, Env: []string{"PFB_TRIGGER=cron"}})
	if o := outcome(t, ctrl); o.Exit != 0 || o.Err != "" {
		t.Fatalf("outcome %+v, want exit 0", o)
	}
	want := filepath.Join(dir, "pfb-core") + " --star-script --hook " + filepath.Join(dir, "hooks", "hook_pre_a.star") + " cron"
	if got := line(t, bufio.NewReader(out)); got != want {
		t.Fatalf("ran %q, want %q", got, want)
	}

	outside := filepath.Join(t.TempDir(), "hook_pre_b.star")
	if err := os.WriteFile(outside, []byte("def hook(ctx):\n    pass\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "hooks", "hook_pre_b.star")); err != nil {
		t.Fatal(err)
	}
	ctrl, _ = startJob(t, dir, link.Job{Name: "hook", Args: []string{"pre", "hook_pre_b.star"}})
	if o := outcome(t, ctrl); o.Exit != 126 {
		t.Fatalf("a .star hook leading out of the hook folder: outcome %+v, want it refused", o)
	}
}
