package feedrun

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

type panicWriter struct{ hit *bool }

func (p panicWriter) Write([]byte) (int, error) {
	*p.hit = true
	panic("parse error sink failed")
}

// Scenario: the run panics after its download was staged.
// Given a published baseline and a changed source with a line the parser rejects, when the caller's parse-error writer
// panics, then the panic goes on unwinding and the run publishes nothing: the feed folder is as it was and no run folder
// is left.
func TestAPanickingRunPublishesNothing(t *testing.T) {
	stage, feed, source := localStage(t)
	dir := stage.Dirs["ipv4"]
	writeFile(t, source, "198.51.100.1\n")
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the baseline run = %+v", r)
	}
	baseline := publishedState(t, dir)
	writeFile(t, source, "1.2.3.4.5\n198.51.100.2\n")
	hit := false
	stage.ParseErrors = map[string]io.Writer{"ipv4": panicWriter{&hit}}
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		runs(stage, feed, "none")
	}()
	if !hit || recovered == nil {
		t.Fatalf("the parse-error writer was reached = %v, panic = %v, want both", hit, recovered)
	}
	if got := publishedState(t, dir); !reflect.DeepEqual(got, baseline) {
		t.Errorf("the feed folder is %q after a panicking run, want %q", got, baseline)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), runPrefix) {
			t.Errorf("run folder %s is left after the panic", e.Name())
		}
	}
}

// Scenario: a post-script that appears after the first lookup.
// Given a feed whose configured post-script is no file when the run starts and is installed while the download transfers,
// when the run parses, then the script runs.
func TestALatePostScriptRuns(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("198.51.100.1\n"))
	}))
	defer server.Close()
	stage := testStage(t)
	scriptDir, witness := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	stage.ScriptDirs = []string{scriptDir}
	resolve := stage.Fetcher.Policy.Resolve
	stage.Fetcher.Policy.Resolve = func(c context.Context, host string) ([]netip.Addr, error) {
		script := "#!/bin/sh\ntouch '" + witness + "'\n"
		if err := os.WriteFile(filepath.Join(scriptDir, "ip_post_test.sh"), []byte(script), 0o755); err != nil {
			t.Error(err)
		}
		return resolve(c, host)
	}
	feed := testFeed("ipv4", "enabled", "auto", server.URL+"/feed")
	feed.PostScript = "ip_post_test.sh"
	if got := runs(stage, feed, "download"); got.Outcome != "changed" || got.PostScriptFailed {
		t.Fatalf("the run = %+v, want the download parsed", got)
	}
	if _, err := os.Stat(witness); err != nil {
		t.Fatalf("the late post-script did not run: %v", err)
	}
}

// Scenario: given a post-script folder that cannot be made, when the feed has no post-script, then
// nothing is staged and nothing fails; a configured name that resolves to no file still gets its copy, as a script that
// appears mid-run must never write a published file.
func TestAnUnsetPostScriptStagesNoCopy(t *testing.T) {
	for name, tc := range map[string]struct {
		script string
		failed bool
	}{"empty": {"", false}, "unresolved name": {"ip_post_missing.sh", true}} {
		t.Run(name, func(t *testing.T) {
			stage, feed, source := localStage(t)
			writeFile(t, source, "198.51.100.1\n")
			feed.PostScript = tc.script
			withFault(t, func(op, path string) error {
				if op == "rename" && filepath.Base(filepath.Dir(path)) == ".post" {
					return syscall.EIO
				}
				return nil
			})
			got := runs(stage, feed, "none")
			if got.Outcome != "changed" || got.PostScriptFailed != tc.failed {
				t.Errorf("the run = %+v, want the download published with PostScriptFailed = %v", got, tc.failed)
			}
		})
	}
}
