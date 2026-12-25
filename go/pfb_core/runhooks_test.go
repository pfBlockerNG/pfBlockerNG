package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks/hookstest"
)

// WHEN the hook context has been read in full by the time a signal ends the wait for it THEN the one-shot goes on with
// what it read, on every call, whichever ready case select would pick.
func TestHookInputTakesAFinishedReadOverASimultaneousSignal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := range 200 {
		got := make(chan hookInput, 1)
		got <- hookInput{data: []byte("{}")}
		in, ok := awaitHookInput(ctx, got)
		if !ok || string(in.data) != "{}" {
			t.Fatalf("call %d: got %q and read %v, want the finished read {} taken", i, in.data, ok)
		}
	}
}

// WHEN the settings come through an adapter program THEN the one-shot never looks at the --state-dir, which a stalled
// mount could hang on: only the file backend needs it.
func TestRunHooksThroughTheAdapterNeverChecksTheStateDirectory(t *testing.T) {
	stats, orig := 0, statStateDir
	statStateDir = func(name string) (fs.FileInfo, error) { stats++; return orig(name) }
	t.Cleanup(func() { statStateDir = orig })
	dir := t.TempDir()
	var stderr bytes.Buffer
	status := runHooks(context.Background(), "pre", filepath.Join(dir, "missing"), "", filepath.Join(dir, "no-backend"),
		hooks.Runner{Dir: dir}, strings.NewReader("{}"), &bytes.Buffer{}, &stderr)
	if stats != 0 || status != 1 || !strings.Contains(stderr.String(), "from the adapter backend") {
		t.Errorf("state directory checks %d, status %d and stderr %q; want 0, 1 and the adapter's failure", stats, status,
			stderr.String())
	}
}

// WHEN `pfb-core --run-hooks` runs a Starlark hook that chose a credential set THEN the hook gets its values, as in an Update,
// Scenario: the credentials projection holds a value its schema refuses. One line says the sets cannot be read; the shell hook
// and the Starlark hook without sets run, and the one that chose a set is skipped with its line. No value is in the log.
func TestRunHooksRunsTheHooksWithoutSetsWhenTheCredentialsAreRefused(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	dir := hookstest.Open(t)
	hookDir, stateDir := filepath.Join(dir, "hooks"), filepath.Join(dir, "state")
	for _, d := range []string{hookDir, stateDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"hook_pre_a.sh":   "#!/bin/sh\necho shell ran\n",
		"hook_pre_b.star": "def hook(ctx):\n    print(\"set \" + ctx[\"secrets\"][\"tg\"][\"token\"])\n",
		"hook_pre_c.star": "def hook(ctx):\n    print(\"star ran\")\n",
	} {
		if err := os.WriteFile(filepath.Join(hookDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	row := `{"id": "%d", "when": "pre", "script": "%s", "description": "", "timeout": 60, "enabled": true, "credentialSets": [%s]}`
	doc := `{"format": 1, "revision": 1, "projections": {
	  "hooks": {"values": {"rows": [` + fmt.Sprintf(row, 0, "hook_pre_a.sh", "") + `, ` + fmt.Sprintf(row, 1, "hook_pre_b.star", `{"id": "tg"}`) +
		`, ` + fmt.Sprintf(row, 2, "hook_pre_c.star", "") + `]}},
	  "credentials": {"values": {"sets": [{"id": "tg", "values": [{"name": "token", "value": "refused\u0001tok-5490"}]}]}}}}`
	if err := os.WriteFile(filepath.Join(stateDir, "settings.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	status := runHooks(context.Background(), "pre", stateDir, "", "", hooks.Runner{Dir: hookDir, Grace: time.Second},
		strings.NewReader("{}"), &bytes.Buffer{}, &stderr)
	log := stderr.String()
	for _, want := range []string{"cannot read the credential sets from the file backend", "shell ran", "star ran",
		"pre #1 script 'hook_pre_b.star' needs the credential set tg, which this node does not have; skipping"} {
		if !strings.Contains(log, want) {
			t.Errorf("main log:\n%s\nwant %q", log, want)
		}
	}
	if status != 0 || strings.Count(log, "credential sets from") != 1 || strings.Contains(log, "tok-5490") {
		t.Errorf("status %d, main log:\n%s\nwant 0, one line on the sets and no value", status, log)
	}
}

// and the main log holds the hook's output without them (issue #5490).
func TestRunHooksGivesAStarlarkHookItsCredentialSetAndHidesIt(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	const token = "tok-5490-abcdef"
	dir := hookstest.Open(t)
	hookDir, stateDir := filepath.Join(dir, "hooks"), filepath.Join(dir, "state")
	for _, d := range []string{hookDir, stateDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	body := "def hook(ctx):\n    print(\"token=\" + ctx[\"secrets\"][\"tg\"][\"token\"] + \" when=\" + ctx[\"when\"])\n"
	if err := os.WriteFile(filepath.Join(hookDir, "hook_pre_a.star"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	doc := `{"format": 1, "revision": 1, "projections": {
	  "hooks": {"values": {"rows": [{"id": "0", "when": "pre", "script": "hook_pre_a.star", "description": "", "timeout": 60,
	    "enabled": true, "credentialSets": [{"id": "tg"}]}]}},
	  "credentials": {"values": {"sets": [{"id": "tg", "values": [{"name": "token", "value": "` + token + `"}]}]}}}}`
	if err := os.WriteFile(filepath.Join(stateDir, "settings.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	status := runHooks(context.Background(), "pre", stateDir, "", "", hooks.Runner{Dir: hookDir, Grace: time.Second},
		strings.NewReader("{}"), &bytes.Buffer{}, &stderr)
	if log := stderr.String(); status != 0 || !strings.Contains(log, "token=[redacted] when=pre") || strings.Contains(log, token) {
		t.Errorf("status %d, main log:\n%s\nwant 0 and the hook's line, its token hidden", status, log)
	}
}

// WHEN the feeds catalog renamed a field THEN a hook outside an Update finds the stored value by the new name (#5692).
func TestRunHooksGivesARenamedFieldByItsNewName(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	dir := hookstest.Open(t)
	hookDir, stateDir := filepath.Join(dir, "hooks"), filepath.Join(dir, "state")
	if err := errors.Join(os.Mkdir(hookDir, 0o755), os.Mkdir(stateDir, 0o755)); err != nil {
		t.Fatal(err)
	}
	real := feedbundle.InstalledCatalog
	t.Cleanup(func() { feedbundle.InstalledCatalog = real })
	feedbundle.InstalledCatalog = func(_, state string) feedbundle.Catalog {
		if state != stateDir {
			t.Errorf("state %q", state)
		}
		return feedbundle.Catalog{Renamed: map[string]map[string][]string{"tg": {"token": {"api_key"}}}}
	}
	body := "def hook(ctx):\n    print(\"length %d\" % len(ctx[\"secrets\"][\"tg\"][\"token\"]))\n"
	doc := `{"format": 1, "revision": 1, "projections": {
	  "hooks": {"values": {"rows": [{"id": "0", "when": "pre", "script": "hook_pre_a.star", "description": "", "timeout": 60,
	    "enabled": true, "credentialSets": [{"id": "tg"}]}]}},
	  "credentials": {"values": {"sets": [{"id": "tg", "values": [{"name": "api_key", "value": "abcdefghi"}]}]}}}}`
	if err := errors.Join(os.WriteFile(filepath.Join(hookDir, "hook_pre_a.star"), []byte(body), 0o644),
		os.WriteFile(filepath.Join(stateDir, "settings.json"), []byte(doc), 0o600)); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	status := runHooks(context.Background(), "pre", stateDir, "", "", hooks.Runner{Dir: hookDir, Grace: time.Second},
		strings.NewReader("{}"), &bytes.Buffer{}, &stderr)
	if log := stderr.String(); status != 0 || !strings.Contains(log, "length 9") {
		t.Errorf("status %d, main log:\n%s\nwant 0 and the hook's line", status, log)
	}
}
