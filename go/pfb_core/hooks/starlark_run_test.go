//go:build linux || freebsd

package hooks_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks/hookstest"
)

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
