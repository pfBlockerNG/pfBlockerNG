package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// hookOutcome is the JSON the Outpost answers the hook job with: skipped is why it did not run the hook.
func hookOutcome(t *testing.T, dir string, args ...string) (exit int, skipped, errText string) {
	t.Helper()
	ctrl, _ := startJob(t, dir, link.Job{Name: "hook", Args: args})
	_ = ctrl.SetReadDeadline(time.Now().Add(watchdog))
	var o struct {
		Exit    int
		Skipped string
		Err     string
	}
	if err := json.NewDecoder(ctrl).Decode(&o); err != nil {
		t.Fatalf("STUCK or broken: no outcome: %v", err)
	}
	return o.Exit, o.Skipped, o.Err
}

// The Outpost, not Core, judges a hook's file (#4452): one it does not run is answered with the reason, and runs nothing.
func TestAHookTheOutpostDoesNotRunIsAnsweredWithWhy(t *testing.T) {
	const ran = "#!/bin/sh\ntouch \"$RAN\"\n"
	dir := jobRoot(t, map[string]string{"pfb_core_settings.sh": ran, "hooks/hook_pre_b.txt": ran, "hooks/hook_post_c.sh": ran,
		"hooks/hook_pre_i.sh": "#!/nonexistent/python3 -u\n", "hooks/hook_pre_i.py": "#! /nonexistent/python3\n"})
	t.Setenv("RAN", filepath.Join(dir, "ran"))
	if err := os.Symlink(filepath.Join(dir, "pfb_core_settings.sh"), filepath.Join(dir, "hooks", "hook_pre_out.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "hooks", "hook_pre_dir.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	invalid := "not a valid file in " + filepath.Join(dir, "hooks")
	const interpreter = "names interpreter '/nonexistent/python3', which does not exist"
	for _, c := range []struct{ name, script, want string }{
		{"missing", "hook_pre_missing.sh", invalid},
		{"a path", "../pfb_core_settings.sh", invalid},
		{"another suffix", "hook_pre_b.txt", invalid},
		{"a hook of the other fire point", "hook_post_c.sh", invalid},
		{"a symlink leading out of the folder", "hook_pre_out.sh", invalid},
		{"a folder", "hook_pre_dir.sh", invalid},
		{"a missing interpreter, with an argument", "hook_pre_i.sh", interpreter},
		{"a missing interpreter of a .py hook", "hook_pre_i.py", interpreter},
	} {
		if exit, skipped, errText := hookOutcome(t, dir, "pre", c.script); exit != 126 || skipped != c.want || errText != "" {
			t.Errorf("%s: exit %d, skipped %q, err %q; want 126 and skipped %q", c.name, exit, skipped, errText, c.want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("a skipped hook ran")
	}
}

// A hook that is not skipped runs whatever its #! line looks like to a careless reader: a Starlark hook's is a comment, and
// a hook without the executable bit is no skip but a start that failed.
func TestAStarlarkHooksShebangIsNoInterpreterAndANonExecutableHookFailsToStart(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb-core": "#!/bin/sh\necho \"$3\"\n", "hooks/hook_post_s.star": "#!/nonexistent/starlark\n",
		"hooks/hook_post_x.sh": "#!/bin/sh\n"})
	if err := os.Chmod(filepath.Join(dir, "hooks", "hook_post_x.sh"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctrl, out := startJob(t, dir, link.Job{Name: "hook", Args: []string{"post", "hook_post_s.star"}})
	if o := outcome(t, ctrl); o.Exit != 0 || o.Err != "" {
		t.Fatalf("outcome %+v, want the Starlark hook run", o)
	}
	if got, want := line(t, bufio.NewReader(out)), filepath.Join(dir, "hooks", "hook_post_s.star"); got != want {
		t.Errorf("ran %q, want %q", got, want)
	}
	exit, skipped, errText := hookOutcome(t, dir, "post", "hook_post_x.sh")
	if exit != 126 || skipped != "" || !strings.Contains(errText, "permission denied") {
		t.Errorf("exit %d, skipped %q, err %q; want 126, permission denied and no skip", exit, skipped, errText)
	}
}
