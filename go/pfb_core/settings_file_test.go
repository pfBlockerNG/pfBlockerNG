// Core over --settings-file (#4752): the platform renders the settings into a file, and Core only reads it.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// settingsDocument is a settings file at revision whose projections hold values, and the defaults for the rest.
func settingsDocument(t *testing.T, revision int, values map[string]any) string {
	t.Helper()
	projections := map[string]any{}
	for id, v := range values {
		projections[id] = map[string]any{"values": v}
	}
	return jsonString(t, map[string]any{"format": 1, "revision": revision, "projections": projections})
}

// wantNoSettingsIn fails when dir holds a settings document, or the rest of a write of one.
func wantNoSettingsIn(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == "core.lock" }) {
		t.Errorf("%s holds %v, want core.lock at least: the listing proves nothing otherwise", dir, entries)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "settings.json") {
			t.Errorf("Core wrote %s in its state directory", e.Name())
		}
	}
}

// WHEN the platform replaces the file THEN Core keeps serving what it read until SettingsChanged (or the start of an Update,
// which reads the file again too), and then serves the new document at the revision the platform gave it, a lower one too: a rollback.
func TestCoreServesThePlatformsSettingsFileAndReadsItAgainAtSettingsChanged(t *testing.T) {
	file := filepath.Join(scratchDir(t), "pfblockerng.json")
	replaceFile(t, file, settingsDocument(t, 5, map[string]any{"dns": map[string]any{"decisionCacheMax": 5000}}), 0o600)
	c := startCore(t, scratchDir(t), "--settings-file", file)
	serves := func(when string, snap snapshot, revision uint64, cache float64) {
		t.Helper()
		if !snap.Initialized || snap.Revision != revision || snap.Projections[0].Value["decisionCacheMax"] != cache {
			t.Errorf("%s: initialized %t, revision %d, decisionCacheMax %v; want revision %d and %v", when, snap.Initialized,
				snap.Revision, snap.Projections[0].Value["decisionCacheMax"], revision, cache)
		}
	}
	serves("at the start", snapshotOf(t, c.post("GetSettings", `{}`)), 5, 5000)
	if !strings.Contains(c.stderr.String(), "settings: platform file revision 5") {
		t.Errorf("the log does not say which backend Core reads, and at which revision:\n%s", c.stderr.String())
	}
	for _, next := range []struct {
		revision int
		cache    float64
	}{{6, 6000}, {4, 4000}} {
		before := snapshotOf(t, c.post("GetSettings", `{}`))
		replaceFile(t, file, settingsDocument(t, next.revision, map[string]any{"dns": map[string]any{"decisionCacheMax": next.cache}}), 0o600)
		serves("before SettingsChanged", snapshotOf(t, c.post("GetSettings", `{}`)), before.Revision, before.Projections[0].Value["decisionCacheMax"].(float64))
		serves("SettingsChanged", snapshotOf(t, c.post("SettingsChanged", `{}`)), uint64(next.revision), next.cache)
		serves("afterwards", snapshotOf(t, c.post("GetSettings", `{}`)), uint64(next.revision), next.cache)
	}
	wantNoSettingsIn(t, c.state)
}

// GIVEN a file Core may not write, with a group name a load cleans and one it leaves out
// WHEN Core starts, reads it again and is asked to save and to initialize
// THEN it serves the clean name, reports the fault once, refuses both writes saying whose settings they are, whatever they
// hold, and no settings document is written anywhere.
func TestCoreNeverWritesThePlatformsSettings(t *testing.T) {
	dir := scratchDir(t)
	file := filepath.Join(dir, "pfblockerng.json")
	document := settingsDocument(t, 5, map[string]any{"feeds/ipv4": map[string]any{"groups": []any{
		map[string]any{"name": "Pfb Group!"}, map[string]any{"name": "!!!"}}}})
	replaceFile(t, file, document, 0o400)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	c := startCore(t, scratchDir(t), "--settings-file", file)

	for range 2 {
		snap := snapshotOf(t, c.post("SettingsChanged", `{}`))
		groups := snap.Projections[1].Value["groups"].([]any)
		if snap.Revision != 5 || len(groups) != 1 || groups[0].(map[string]any)["name"] != "PfbGroup" {
			t.Errorf("SettingsChanged = revision %d, groups %v; want revision 5 and PfbGroup alone", snap.Revision, groups)
		}
	}
	served := c.post("GetSettings", `{}`)
	for _, w := range []struct{ method, body string }{
		{"SaveSettings", `{"requestId":"s1","expectedRevision":5,"changes":{"dns":{"control":true}}}`},
		{"SaveSettings", `{"requestId":"s2","expectedRevision":4,"changes":{"dns":{"control":true}}}`},
		{"SaveSettings", `{"requestId":"s3","expectedRevision":5,"changes":{"dns":{"control":"no"}}}`},
		{"InitializeSettings", `{"requestId":"i1","settings":{"dns":{"control":true}}}`},
	} {
		refused := c.post(w.method, w.body)
		wantError(t, refused, http.StatusConflict, codeConflict)
		if !bytes.Contains(refused.body, []byte("the platform owns the settings")) {
			t.Errorf("%s %s = %s, want it to say that the platform owns the settings", w.method, w.body, refused.body)
		}
	}
	wantJSON(t, c.post("GetSettings", `{}`), http.StatusOK, string(served.body))

	// the dry run stays: it writes nothing
	wantJSON(t, c.post("ValidateSettings", `{"changes":{"dns":{"control":true}}}`), http.StatusOK, `{}`)
	wantError(t, c.post("ValidateSettings", `{"changes":{"dns":{"control":"no"}}}`), http.StatusBadRequest, codeInvalidArgument, "changes.dns.control")

	if n := strings.Count(c.stderr.String(), `the name "!!!" is left out`); n != 1 {
		t.Errorf("the fault is logged %d times over three reads, want once:\n%s", n, c.stderr.String())
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != document {
		t.Errorf("the platform's file = %s, %v; want it as the platform wrote it", got, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("the platform's folder holds %v, %v; want its file alone", entries, err)
	}
	wantNoSettingsIn(t, c.state)
}

// brokenSettings are the ways a settings file cannot be read, each as what makes the good file at path so.
var brokenSettings = map[string]func(t *testing.T, path string){
	"missing": func(t *testing.T, path string) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	},
	"truncated": func(t *testing.T, path string) {
		replaceFile(t, path, `{"format":1,"revision":6,"projections":{"feeds/ipv4":{"values":{"groups":[{"name":"g","feeds":[`+
			`{"header":"h","url":"https://example.com/l","credentials":"user:s3cret"`, 0o600)
	},
	"holding a value Core refuses": func(t *testing.T, path string) {
		replaceFile(t, path, settingsDocument(t, 6, map[string]any{"feeds/ipv4": map[string]any{"groups": []any{map[string]any{"name": "g",
			"feeds": []any{map[string]any{"header": "h", "url": "https://example.com/l", "credentials": "user:s3cret/"}}}}}}), 0o600)
	},
	"without a revision": func(t *testing.T, path string) { replaceFile(t, path, `{"format":1,"projections":{}}`, 0o600) },
}

// WHEN the file cannot be read at SettingsChanged THEN the error is reported, without a secret, the last good settings stay,
// and the next good file is read.
func TestASettingsFileThatCannotBeReadLeavesTheLastGoodSettings(t *testing.T) {
	for name, breakIt := range brokenSettings {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(scratchDir(t), "pfblockerng.json")
			replaceFile(t, file, settingsDocument(t, 5, map[string]any{"dns": map[string]any{"control": true}}), 0o600)
			c := startCore(t, scratchDir(t), "--settings-file", file)
			good := c.post("GetSettings", `{}`)
			breakIt(t, file)
			failed := c.post("SettingsChanged", `{}`)
			wantError(t, failed, http.StatusServiceUnavailable, codeUnavailable)
			wantJSON(t, c.post("GetSettings", `{}`), http.StatusOK, string(good.body))
			if bytes.Contains(failed.body, []byte("s3cret")) || strings.Contains(c.stderr.String(), "s3cret") {
				t.Errorf("a secret is in the error %s or the log:\n%s", failed.body, c.stderr.String())
			}
			replaceFile(t, file, settingsDocument(t, 7, nil), 0o600)
			if snap := snapshotOf(t, c.post("SettingsChanged", `{}`)); snap.Revision != 7 || snap.Projections[0].Value["control"] != false {
				t.Errorf("SettingsChanged over the next good file = %+v, want revision 7 with control off", snap)
			}
		})
	}
}

// WHEN the file cannot be read at the start THEN Core does not come up: neither uninitialized nor on a settings.json its state
// directory still holds.
func TestCoreDoesNotStartWithoutThePlatformsSettingsFile(t *testing.T) {
	for name, breakIt := range brokenSettings {
		t.Run(name, func(t *testing.T) {
			dir, file := scratchDir(t), filepath.Join(scratchDir(t), "pfblockerng.json")
			if err := os.Mkdir(filepath.Join(dir, "state"), 0o700); err != nil {
				t.Fatal(err)
			}
			replaceFile(t, filepath.Join(dir, "state", "settings.json"), settingsDocument(t, 9, nil), 0o600)
			replaceFile(t, file, settingsDocument(t, 5, nil), 0o600)
			breakIt(t, file)
			code, log := runOnce(t, coreArgs(dir, "run", "--settings-file", file)...)
			if code != 1 || !strings.Contains(log, "cannot read the settings from the platform file backend") || strings.Contains(log, "serving API") {
				t.Errorf("run = %d, want 1 and the reason; its log:\n%s", code, log)
			}
			if strings.Contains(log, "s3cret") {
				t.Errorf("the log holds a secret:\n%s", log)
			}
		})
	}
}

// WHEN an Update runs THEN its loop reads the platform's file too, also once it was replaced, and never a settings.json in the
// state directory.
func TestTheUpdateLoopReadsThePlatformsSettingsFile(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	f.release()
	dir, file := scratchDir(t), filepath.Join(scratchDir(t), "pfblockerng.json")
	if err := os.Mkdir(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	replaceFile(t, filepath.Join(dir, "state", "settings.json"), settingsDocument(t, 9, nil), 0o600)
	flags, _ := loopFlags(t)
	replaceFile(t, file, settingsDocument(t, 5, nil), 0o600)
	c := startCore(t, dir, append([]string{"--update-cmd", f.path, "--update-loop", "--settings-file", file}, flags...)...)
	update := func(id, revision string) {
		t.Helper()
		wantJSON(t, c.post("StartUpdate", `{"requestId":"`+id+`","trigger":"manual"}`), http.StatusOK, `{}`)
		var end updateView
		defer func() { // runs when a wait below gives up too
			if t.Failed() {
				t.Logf("want an Update that logs settings revision %s; the last log seen:\n%s", revision, end.Log)
			}
		}()
		waitFor(t, func() bool { // the transcript tells this Update from the one before
			end = c.waitFinished("manual")
			return strings.Contains(end.Log, "settings revision "+revision+"\n") || end.Update.Result != "success"
		})
		if end.Update.Result != "success" {
			t.Errorf("the Update at revision %s = %+v, want a success", revision, end)
		}
	}
	update("u1", "5")
	replaceFile(t, file, settingsDocument(t, 6, nil), 0o600)
	if snap := snapshotOf(t, c.post("SettingsChanged", `{}`)); snap.Revision != 6 {
		t.Fatalf("SettingsChanged = revision %d, want 6", snap.Revision)
	}
	update("u2", "6")
	var loop map[string]any
	if err := json.Unmarshal(workerMembers(t, c, "update.log.request")["loop"], &loop); err != nil || loop["settingsFile"] != file {
		t.Errorf("the worker's loop = %v, %v; want settingsFile %s", loop, err, file)
	}
}

// A flag that could leave Core on other settings than the platform's is a usage error, in the hooks' one-shot too.
func TestTheSettingsFileFlagIsRefusedWhenItCannotWork(t *testing.T) {
	dir := scratchDir(t)
	file := filepath.Join(dir, "pfblockerng.json")
	base := coreArgs(dir, "run")
	hooks := []string{"--run-hooks", "pre", "--hook-dir", dir}
	for name, args := range map[string][]string{
		"relative":                    append(slices.Clone(base), "--settings-file", "pfblockerng.json"),
		"empty":                       append(slices.Clone(base), "--settings-file", ""),
		"beside a program":            append(slices.Clone(base), "--settings-file", file, "--settings-backend-cmd", "/bin/true"),
		"beside a program, for hooks": append(slices.Clone(hooks), "--settings-file", file, "--settings-backend-cmd", "/bin/true"),
		"a control character with the loop": append(slices.Clone(base), "--settings-file", file+"\x01",
			"--update-cmd", "/bin/true", "--update-loop"),
	} {
		t.Run(name, func(t *testing.T) {
			stopped, cancel := context.WithCancel(context.Background())
			cancel()
			var stderr bytes.Buffer
			if code := run(stopped, args, &stderr); code != 2 || !strings.Contains(stderr.String(), "settings-file") {
				t.Errorf("run = %d, stderr %q; want 2 and a line that names --settings-file", code, stderr.String())
			}
			if strings.Contains(stderr.String(), "flag provided but not defined") {
				t.Errorf("--settings-file is no flag of Core: %q", stderr.String())
			}
		})
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Errorf("a refused command line made the state directory: %v", err)
	}
}
