package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

const packageShare = "../../src/usr/local/pkg/pfblockerng/core/share"

// WHEN Core starts with the share the package ships THEN its built-in list scripts are exactly those of the shipped feeds
// bundle, whatever an earlier version left, and the admin's stay (#5692).
func TestTheBuiltInListScriptsAreTheBundles(t *testing.T) {
	r := logRig{methods: map[string]method{}}
	state := t.TempDir()
	stale := filepath.Join(state, "builtin_scripts", "ip_pre_pfB_Retired.star")
	changed := filepath.Join(state, "builtin_scripts", "ip_pre_pfB_AWS_EU.star")
	mine := filepath.Join(state, "list_scripts", "ip_pre_mine.star")
	for _, path := range []string{stale, changed, mine} {
		r.write(t, path, "old\n")
	}
	bundle := openFeeds(packageShare, state, t.Errorf)
	if bundle == nil {
		t.Fatal("no bundle")
	}
	scripts := listScripts{builtin: filepath.Join(state, "builtin_scripts"), admin: filepath.Join(state, "list_scripts")}
	if err := scripts.ship(bundle.Scripts); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(scripts.builtin)
	if err != nil || len(entries) != len(bundle.Scripts) {
		t.Errorf("%d built-in files, %v; want the bundle's %d", len(entries), err, len(bundle.Scripts))
	}
	for name, content := range bundle.Scripts {
		path := filepath.Join(scripts.builtin, name)
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Errorf("%s = %q, %v; want the bundle's", name, got, err)
		} else if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("%s: %v, %v; want mode 0644", name, info, err)
		}
	}
	if got, err := os.ReadFile(mine); err != nil || string(got) != "old\n" {
		t.Errorf("the admin's script = %q, %v; want it untouched", got, err)
	}
	// a second start writes nothing: an Update that a former Core started may be reading them
	before, _ := os.Stat(changed)
	if err := scripts.ship(bundle.Scripts); err != nil {
		t.Fatal(err)
	}
	if after, err := os.Stat(changed); err != nil || !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("a second start replaced a script that had not changed (%v)", err)
	}
	if !slices.Equal(scripts.dirs(), []string{scripts.builtin, scripts.admin}) {
		t.Errorf("dirs = %q, want the built-ins first", scripts.dirs())
	}
}

// WHEN one built-in cannot be written THEN the others are all the same, the retired ones go, and the fault is told (#5692).
func TestOneBuiltInThatCannotBeWrittenLeavesTheOthersRight(t *testing.T) {
	r := logRig{methods: map[string]method{}}
	s := listScripts{builtin: t.TempDir()}
	r.write(t, filepath.Join(s.builtin, "ip_pre_pfB_Retired.star"), "old\n")
	r.write(t, filepath.Join(s.builtin, "ip_pre_pfB_Bad.star", "file"), "a folder in the way\n")
	want := map[string]string{"ip_pre_pfB_Bad.star": "bad"}
	for _, name := range strings.Fields("A B C D E F G H") {
		want["ip_pre_pfB_"+name+".star"] = name
	}
	if err := s.ship(want); err == nil || !strings.Contains(err.Error(), "ip_pre_pfB_Bad.star") {
		t.Errorf("ship = %v, want the script it could not write", err)
	}
	for name, content := range want {
		if got, err := os.ReadFile(filepath.Join(s.builtin, name)); name != "ip_pre_pfB_Bad.star" && (err != nil || string(got) != content) {
			t.Errorf("%s = %q, %v; want %q", name, got, err, content)
		}
	}
	if s.builtinHas("ip_pre_pfB_Retired.star") {
		t.Error("the retired script is still there")
	}
}

// WHEN Core starts with a valid feeds bundle in its state THEN it uses it: the catalog is served and the scripts are built-ins.
func TestCoreUsesTheFeedsBundleInItsState(t *testing.T) {
	dir := scratchDir(t)
	file, err := os.ReadFile(filepath.Join(packageShare, "feeds.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	state := coreArgs(dir, "run")[3]
	if os.MkdirAll(state, 0o700) != nil || os.WriteFile(filepath.Join(state, "feeds.bundle"), file, 0o600) != nil {
		t.Fatal("cannot write the bundle")
	}
	c := startCore(t, dir)
	if got := c.post("GetFeedCatalog", `{}`); got.status != http.StatusOK || !strings.Contains(string(got.body), `"version":"v2`) {
		t.Errorf("GetFeedCatalog = %d %.200s, want the bundle's", got.status, got.body)
	}
	if got := c.post("ListListScripts", `{}`); got.status != http.StatusOK || !strings.Contains(string(got.body), `{"name":"ip_pre_pfB_AWS_EU.star","builtin":true}`) {
		t.Errorf("ListListScripts = %d %.200s, want the bundle's scripts", got.status, got.body)
	}
	if _, err := os.Stat(filepath.Join(state, "builtin_scripts", "aws_region_prefixes.star")); err != nil {
		t.Error(err)
	}
}

// WHEN Core's share is unknown or holds no bundle THEN Core says so and goes on without a catalog.
func TestCoreGoesOnWithoutAFeedsBundle(t *testing.T) {
	var log strings.Builder
	logf := func(format string, args ...any) { fmt.Fprintf(&log, format+"\n", args...) }
	if b := openFeeds("", t.TempDir(), logf); b != nil {
		t.Errorf("without a share: %+v", b)
	}
	log.Reset()
	share := t.TempDir()
	if b := openFeeds(share, t.TempDir(), logf); b != nil || !strings.Contains(log.String(), share+"/feeds.bundle: ") {
		t.Errorf("with an empty share: %+v, log %q", b, &log)
	}
	r := logRig{methods: feedCatalogMethods(nil)}
	if _, err := r.call(t, "GetFeedCatalog", `{}`); apiCode(err) != codeUnavailable {
		t.Errorf("GetFeedCatalog without a bundle: %v, want unavailable", err)
	}
}

// WHEN a GUI asks for the catalog THEN Core answers its version, the catalog as released, and every text in the locale asked,
// or else in English (#5692, #5717).
func TestGetFeedCatalogServesTheCatalogAndItsTexts(t *testing.T) {
	bundle := &feedbundle.Bundle{Version: "v2026-12-23.1.aaaaaaa", Catalog: []byte(`{"ipv4":{"G":{"feeds":[{"url":"https://a.example/?a&b"}]}}}`),
		Texts: map[string]map[string]string{"en": {"a": "Hello", "b": "World"}, "pt": {"a": "Olá"}}}
	r := logRig{methods: feedCatalogMethods(bundle)}
	if r.methods["GetFeedCatalog"].mutating {
		t.Error("GetFeedCatalog is a change")
	}
	for params, texts := range map[string]string{
		`{}`:                 `{"a":"Hello","b":"World"}`,
		`{"locale":"pt_BR"}`: `{"a":"Olá","b":"World"}`,
	} {
		got, err := r.call(t, "GetFeedCatalog", params)
		if err != nil {
			t.Fatal(err)
		}
		sameJSON(t, jsonString(t, got), `{"version":"v2026-12-23.1.aaaaaaa","catalog":`+string(bundle.Catalog)+`,"texts":`+texts+`}`)
	}
	if _, err := r.call(t, "GetFeedCatalog", `{"lang":"pt"}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("GetFeedCatalog with an unknown parameter: %v, want invalid_argument", err)
	}
}
