//go:build linux || freebsd

package hooks_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
)

// A program a .star hook started with run() dies with the hook: the hook's timeout kills it, not only the hook.
func TestAProgramAStarlarkHookRunsDiesWithTheHook(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	log := starHook(t, "pre", fmt.Sprintf(`
def hook(ctx):
    run(["/bin/sh", "-c", "echo $$ > %s; exec /bin/sleep 30"], timeout = 60)
`, pidFile), 1, hooks.Context{})
	if !strings.Contains(log, "TIMED OUT after 1s (killed)") {
		t.Fatalf("log:\n%s\nwant the hook timed out", log)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the program never started: %v; log:\n%s", err, log)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("pid %d the hook started with run() outlived the hook", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// run() reports a program a signal ended as 128+n, one that cannot start as 126 and one that does not exist as 127.
func TestRunReportsHowAProgramEnded(t *testing.T) {
	dir := t.TempDir()
	notExec := filepath.Join(dir, "not-exec")
	writeFile(t, notExec, "#!/bin/sh\n", 0o644)
	log := starHook(t, "pre", fmt.Sprintf(`
def hook(ctx):
    print("killed=%%d" %% run(["/bin/sh", "-c", "kill -9 $$"])["status"])
    print("noexec=%%d" %% run([%q])["status"])
    print("missing=%%d" %% run(["/nonexistent/program"])["status"])
`, notExec), 0, hooks.Context{})
	for _, want := range []string{"killed=137", "noexec=126", "missing=127"} {
		if !strings.Contains(log, want) {
			t.Errorf("log:\n%s\nwant %q", log, want)
		}
	}
}

// A hook's load() reads the other .star files of the hook folder.
func TestAStarlarkHookLoadsFromTheHookFolder(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "lib.star"), "greeting = \"from lib\"\n", 0o644)
	writeFile(t, filepath.Join(dir, "hook_pre_t.star"), "load(\"lib.star\", \"greeting\")\n\ndef hook(ctx):\n    print(greeting)\n", 0o644)
	var log bytes.Buffer
	hooks.Runner{Dir: dir, Log: &log, Grace: time.Second}.Run(context.Background(), "pre",
		[]hooks.Hook{{When: "pre", Script: "hook_pre_t.star", Enabled: true}}, hooks.Context{})
	if !strings.Contains(log.String(), "from lib") {
		t.Fatalf("log:\n%s\nwant the loaded value", log.String())
	}
}

// http cuts a response body at 16 MiB.
func TestAStarlarkHookGetsAtMost16MiBOfABody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 17<<20))
	}))
	defer srv.Close()
	log := starHook(t, "post", fmt.Sprintf("def hook(ctx):\n    print(\"len=%%d\" %% len(http.get(%q)[\"body\"]))\n", srv.URL), 0,
		hooks.Context{})
	if want := fmt.Sprintf("len=%d", 16<<20); !strings.Contains(log, want) {
		t.Fatalf("log:\n%s\nwant %q", log, want)
	}
}
