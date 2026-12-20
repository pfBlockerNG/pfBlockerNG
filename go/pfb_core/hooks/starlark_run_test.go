//go:build linux || freebsd

package hooks_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks/hookstest"
)

// A program a .star hook started with run() dies with the hook: killing the hook kills it too. The program holds a FIFO
// open for writing, so the FIFO's reader gets EOF only once it is dead.
func TestAProgramAStarlarkHookRunsDiesWithTheHook(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	dir := t.TempDir()
	held := filepath.Join(dir, "held")
	if err := syscall.Mkfifo(held, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "hook_pre_t.star"), fmt.Sprintf(`
def hook(ctx):
    run(["/bin/sh", "-c", "exec 3> %s; exec /bin/sleep 3600"], timeout = 3600)
`, held), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan string)
	go func() {
		var log bytes.Buffer
		hooks.Runner{Dir: dir, Log: &log, Grace: time.Second}.Run(ctx, "pre",
			[]hooks.Hook{{When: "pre", Script: "hook_pre_t.star", Enabled: true, Timeout: 3600}}, hooks.Context{})
		done <- log.String()
	}()
	f, err := os.Open(held) // returns once the program holds the FIFO
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cancel()
	log := <-done
	if _, err := io.ReadAll(f); err != nil { // EOF: the program is dead
		t.Fatal(err)
	}
	if !strings.Contains(log, "run cancelled") {
		t.Errorf("log:\n%s\nwant the run cancelled", log)
	}
}

// run() reports a program a signal ended as 128+n, one that cannot start as 126 and one that does not exist as 127.
func TestRunReportsHowAProgramEnded(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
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
	if hookstest.AsUser(t) {
		return
	}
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
	if hookstest.AsUser(t) {
		return
	}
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

// A #! line in a .star hook is a Starlark comment: Core runs the hook whatever interpreter the line names.
func TestAStarlarkHooksHashBangLineIsAComment(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	log := starHook(t, "pre", "#!/nonexistent/starlark\ndef hook(ctx):\n    print(\"ran\")\n", 0, hooks.Context{})
	if !strings.Contains(log, "ran") || !strings.Contains(log, "pre #0 completed") {
		t.Fatalf("log:\n%s\nwant the hook ran", log)
	}
}
