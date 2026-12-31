package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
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
	bundle := feedbundle.Installed(packageShare, state, t.Errorf)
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
	if b := feedbundle.Installed("", t.TempDir(), logf); b != nil {
		t.Errorf("without a share: %+v", b)
	}
	log.Reset()
	share := t.TempDir()
	if b := feedbundle.Installed(share, t.TempDir(), logf); b != nil || !strings.Contains(log.String(), share+"/feeds.bundle: ") {
		t.Errorf("with an empty share: %+v, log %q", b, &log)
	}
	r := logRig{methods: feedCatalogMethods(func() (*feedbundle.Bundle, string) { return nil, "" }, nil)}
	if _, err := r.call(t, "GetFeedCatalog", `{}`); apiCode(err) != codeUnavailable {
		t.Errorf("GetFeedCatalog without a bundle: %v, want unavailable", err)
	}
}

// WHEN a GUI asks for the catalog THEN Core answers its version, the catalog as released, and every text in the locale asked,
// or else in English (#5692, #5717).
func TestGetFeedCatalogServesTheCatalogAndItsTexts(t *testing.T) {
	bundle := &feedbundle.Bundle{Version: "v2026-12-23.1.aaaaaaa", Catalog: []byte(`{"ipv4":{"G":{"feeds":[{"url":"https://a.example/?a&b"}]}}}`),
		Texts: map[string]map[string]string{"en": {"a": "Hello", "b": "World"}, "pt": {"a": "Olá"}}}
	waiting := ""
	r := logRig{methods: feedCatalogMethods(func() (*feedbundle.Bundle, string) { return bundle, waiting }, nil)}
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
	waiting = "v2026-12-24.1.bbbbbbb"
	if got, err := r.call(t, "GetFeedCatalog", `{}`); err != nil || !strings.Contains(jsonString(t, got), `"waiting":"v2026-12-24.1.bbbbbbb"`) {
		t.Errorf("GetFeedCatalog does not name the version that waits: %v", err)
	}
	bundle.Categories = []byte(`{"ip":[{"id":"cat.ip.spam","label":{"i18n":"a"}}],"dnsbl":[]}`) // a release from before them has none (#6106)
	if got, err := r.call(t, "GetFeedCatalog", `{}`); err != nil || !strings.Contains(jsonString(t, got), `"categories":`+string(bundle.Categories)) {
		t.Errorf("GetFeedCatalog does not serve the categories: %v", err)
	}
	if _, err := r.call(t, "GetFeedCatalog", `{"lang":"pt"}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("GetFeedCatalog with an unknown parameter: %v, want invalid_argument", err)
	}
}

// WHEN a downloaded bundle waits THEN Core uses it, its scripts too, once that very version is accepted, and not before (#5692).
func TestAcceptFeedCatalogPutsTheBundleThatWaitsInUse(t *testing.T) {
	dir := scratchDir(t)
	file, err := os.ReadFile(filepath.Join(packageShare, "feeds.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	version := feedbundle.Installed(packageShare, "", t.Logf).Version
	state := coreArgs(dir, "run")[3]
	if os.MkdirAll(state, 0o700) != nil || os.WriteFile(filepath.Join(state, "feeds.bundle.new"), file, 0o600) != nil {
		t.Fatal("cannot write the bundle")
	}
	c := startCore(t, dir)
	if got := c.post("GetFeedCatalog", `{}`); got.status == http.StatusOK {
		t.Errorf("a bundle nobody accepted is served: %.200s", got.body)
	}
	if got := c.post("AcceptFeedCatalog", `{"requestId":"1","version":"v2026-01-01.1.aaaaaaa"}`); got.status != http.StatusConflict ||
		!strings.Contains(string(got.body), `"reasonCode":"catalog_not_waiting","reasonParams":{"version":"v2026-01-01.1.aaaaaaa"}`) {
		t.Errorf("AcceptFeedCatalog of another version = %d %s, want a conflict with the code catalog_not_waiting", got.status, got.body)
	}
	for _, id := range []string{"2", "3"} { // a second click
		if got := c.post("AcceptFeedCatalog", `{"requestId":"`+id+`","version":"`+version+`"}`); got.status != http.StatusOK {
			t.Errorf("AcceptFeedCatalog = %d %s", got.status, got.body)
		}
	}
	if got := c.post("GetFeedCatalog", `{}`); got.status != http.StatusOK || !strings.Contains(string(got.body), version) || strings.Contains(string(got.body), "waiting") {
		t.Errorf("GetFeedCatalog = %d %.200s, want %s and none that waits", got.status, got.body, version)
	}
	if got := c.post("ListListScripts", `{}`); !strings.Contains(string(got.body), `{"name":"ip_pre_pfB_AWS_EU.star","builtin":true}`) {
		t.Errorf("ListListScripts = %.200s, want the accepted bundle's scripts", got.body)
	}
	if !feedCatalogMethods(nil, nil)["AcceptFeedCatalog"].mutating {
		t.Error("AcceptFeedCatalog is no change")
	}
}

// WHEN the new bundle cannot be put in use THEN the administrator reads why, not only that it failed (#5692).
func TestAcceptFeedCatalogSaysWhyItFailed(t *testing.T) {
	r := logRig{methods: feedCatalogMethods(nil, func(string) error { return errors.New("no space left on device") })}
	if _, err := r.call(t, "AcceptFeedCatalog", `{"requestId":"1","version":"v2"}`); apiCode(err) != codeUnavailable || !strings.Contains(err.Error(), "no space left") {
		t.Errorf("AcceptFeedCatalog = %v, want unavailable with the cause", err)
	}
}

// WHEN the timer of the check fires THEN there is one, again and again, but only while the package is on and
// scheduled work is not disabled (#5692, #5029).
func TestTheFeedCatalogFollowsTheSettings(t *testing.T) {
	for name, c := range map[string]struct {
		values map[string]any
		checks bool
	}{
		"on":                      {map[string]any{"enabled": true}, true},
		"package off":             {map[string]any{}, false},
		"scheduled work disabled": {map[string]any{"enabled": true, "scheduledWorkDisabled": true}, false},
		"off":                     {map[string]any{"enabled": true, "feedCatalogUpdates": "off"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			var ctx context.Context
			var stop context.CancelFunc
			checks := 0
			kept := &feedbundle.Kept{Share: packageShare, Dir: t.TempDir(), Logf: t.Logf, OnUse: func(*feedbundle.Bundle) error { return nil },
				Proxy: func() (*url.URL, error) { // no request leaves the test
					if checks++; checks == 2 {
						stop()
					}
					return nil, os.ErrInvalid
				}}
			lanes := laneSettingsOver(t, c.values, t.Logf)
			kept.Start(feedUpdates(lanes))
			long := 50 * time.Millisecond
			if c.checks { // it ends with the second check
				long = watchdog
			}
			ctx, stop = context.WithTimeout(t.Context(), long)
			defer stop()
			followFeeds(ctx, kept, lanes, nil, 0, time.Millisecond)
			if c.checks != (checks >= 2) || !c.checks && checks != 0 {
				t.Errorf("%d checks", checks)
			}
		})
	}
}

// WHEN the setting is off as Core starts, or changes to it, THEN what was downloaded goes at once (#5692).
func TestCoreDropsTheDownloadedCatalogWhenTheSettingIsOff(t *testing.T) {
	file, err := os.ReadFile(filepath.Join(packageShare, "feeds.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	for _, atStart := range []string{"off", "notify"} {
		dir := scratchDir(t)
		state := coreArgs(dir, "run")[3]
		waiting := filepath.Join(state, "feeds.bundle.new")
		gone := func() bool { _, err := os.Stat(waiting); return os.IsNotExist(err) }
		settingsFile := filepath.Join(dir, "pfblockerng.json")
		set := func(revision int, updates string) {
			replaceFile(t, settingsFile, settingsDocument(t, revision, map[string]any{"maintenance": map[string]any{"feedCatalogUpdates": updates}}), 0o600)
		}
		if err := errors.Join(os.MkdirAll(state, 0o700), os.WriteFile(waiting, file, 0o600)); err != nil {
			t.Fatal(err)
		}
		set(1, atStart)
		c := startCore(t, dir, "--settings-file", settingsFile)
		if gone() != (atStart == "off") {
			t.Errorf("a start with %s: the bundle that waited is gone: %t", atStart, gone())
		}
		set(2, "off")
		if got := c.post("SettingsChanged", `{}`); got.status != http.StatusOK {
			t.Errorf("SettingsChanged = %d %s", got.status, got.body)
		}
		for deadline := time.Now().Add(watchdog); !gone(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the change to off was not followed")
			}
		}
	}
}

// WHEN the platform has a proxy THEN the check uses it with its login, and one that cannot be used stops the check.
func TestTheFeedCatalogIsFetchedThroughThePlatformsProxy(t *testing.T) {
	for want, ingest := range map[string]map[string]any{
		"<nil>":                     {},
		"http://u:p@proxy.lan:3128": {"proxyUrl": "http://proxy.lan:3128", "proxyUser": "u", "proxyPassword": "p"},
		"error":                     {"proxyUnusable": true},
	} {
		path := filepath.Join(t.TempDir(), "settings.json")
		replaceFile(t, path, settingsDocument(t, 1, map[string]any{"ingest": ingest}), 0o600)
		store, err := settings.Load(&settings.PlatformFile{Path: path}, settings.Production())
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := feedProxy(store)()
		if got := fmt.Sprint(proxy); err == nil && got != want || err != nil && want != "error" {
			t.Errorf("%v: %s, %v; want %s", ingest, got, err, want)
		}
	}
}
