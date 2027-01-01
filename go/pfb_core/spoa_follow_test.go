package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// spoaOver is a SPOA engine over the lists under db and settings b holds, with SettingsChanged as Core serves it.
func spoaOver(t *testing.T, db string, b *csBackend) (*spoaEngine, *settings.Store, func()) {
	t.Helper()
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	eng := newSPOAEngine(context.Background(), db, st, nil)
	methods := map[string]method{"SettingsChanged": {call: func(ctx context.Context, _ []byte) (any, error) {
		_, err := st.Reload(ctx)
		return nil, err
	}}}
	eng.wrap(methods)
	return eng, st, func() {
		t.Helper()
		if _, err := methods["SettingsChanged"].call(context.Background(), nil); err != nil {
			t.Fatalf("SettingsChanged: %v", err)
		}
	}
}

func setSettings(b *csBackend, values map[string]map[string]any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.values = values
}

// GIVEN SPOA lists off WHEN a read of the settings that is no SettingsChanged (the maintenance lane's, the one before an
// Update) finds them turned on THEN SPOA answers from the lists: it follows the settings Core holds, whoever read them (#4454).
func TestSPOAFollowsTheSettingsWhateverReadThem(t *testing.T) {
	b := &csBackend{values: map[string]map[string]any{"spoa": {"enabled": false}}}
	eng, st, _ := spoaOver(t, t.TempDir(), b)
	eng.Reload()
	setSettings(b, map[string]map[string]any{"spoa": {"enabled": true}})
	if _, err := st.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return eng.status().Enabled })
}

// GIVEN a reload building the lists the settings turned on WHEN the settings turn them off again before it is done THEN the
// tree it built is never served: nothing serves settings already replaced, not even until the next build (#4454).
func TestASPOABuildTheSettingsOvertookIsNeverServed(t *testing.T) {
	deny := filepath.Join(t.TempDir(), "deny")
	if err := os.Mkdir(deny, 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(deny, "A_v4.txt")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	b := &csBackend{values: map[string]map[string]any{"spoa": {"enabled": true}}}
	eng, st, _ := spoaOver(t, filepath.Dir(deny), b)
	done := make(chan struct{})
	go func() { eng.Reload(); close(done) }()
	// The reload is reading the list once the FIFO has a reader: only then does a non-blocking open for writing succeed
	var w *os.File
	var err error
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if w, err = os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			break
		}
		if !errors.Is(err, syscall.ENXIO) || time.Now().After(deadline) {
			t.Fatalf("the reload never read the list: %v", err)
		}
		runtime.Gosched()
	}
	defer w.Close()
	setSettings(b, map[string]map[string]any{"spoa": {"enabled": false}})
	if _, err := st.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("198.51.100.0/24\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the reload never ended")
	}
	if s := eng.status(); s.Enabled || s.Generation != 0 {
		t.Fatalf("status = %+v; want the lists off and no tree served since the start (generation 0)", s)
	}
}

// GIVEN a feed of group G applied by the last Update WHEN the feed is disabled (applied by the next Update) and, before that
// Update, the SPOA alias filter is set to G's alias THEN SPOA answers from G's lists as the firewall's alias holds them: the
// files on disk are named by the feeds the Update that wrote them had, not by a feeds change still waiting (#4454).
func TestASPOAFilterChangeNamesTheListsAsTheirUpdateDid(t *testing.T) {
	db := t.TempDir()
	if err := os.Mkdir(filepath.Join(db, "deny"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(db, "deny", "G.F_v4.txt"), []byte("198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	group := func(enabled bool) map[string]any {
		return map[string]any{"feeds": []any{map[string]any{"id": feedID("F"), "name": "F", "url": "https://example.org/f.txt"}},
			"groups": []any{map[string]any{"name": "G", "action": "Deny_Inbound", "entries": []any{map[string]any{"ref": feedID("F"), "enabled": enabled}}}}}
	}
	b := &csBackend{values: map[string]map[string]any{"spoa": {"enabled": true}, "feeds/ipv4": group(true)}}
	eng, _, settingsChanged := spoaOver(t, db, b)
	eng.Reload() // the Update's end
	setSettings(b, map[string]map[string]any{"spoa": {"enabled": true, "aliases": "pfB_G_v4"}, "feeds/ipv4": group(false)})
	settingsChanged()
	acts, blocked, err := eng.Handle(context.Background(), []spoa.Message{{Name: "pfb-check",
		Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("198.51.100.7"))}}}})
	v, _ := json.Marshal(actionVars(acts))
	if err != nil || !blocked || actionVars(acts)["alias"].String != "pfB_G_v4" {
		t.Fatalf("198.51.100.7 = blocked %t, %s, %v; want blocked by pfB_G_v4, as the applied alias holds it", blocked, v, err)
	}
}

// GIVEN SPOA lists off WHEN the settings change only the alias filter THEN nothing is rebuilt: lists nothing answers from
// are no reload, as at an Update's end (#4454).
func TestASPOAFilterChangeWhileTheListsAreOffRebuildsNothing(t *testing.T) {
	b := &csBackend{values: map[string]map[string]any{"spoa": {"enabled": false}}}
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	eng := newSPOAEngine(context.Background(), t.TempDir(), nil, nil)
	eng.store = st // no watcher: the call below is the only follow
	setSettings(b, map[string]map[string]any{"spoa": {"enabled": false, "aliases": "pfB_A_v4"}})
	if _, err := st.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := eng.follow(); s != nil || eng.status().Generation != 0 {
		t.Fatalf("follow = %+v, generation %d; want nothing rebuilt while the lists stay off", s, eng.status().Generation)
	}
}

// GIVEN a tree served from the lists WHEN an Update ends (or ReloadSPOA) once the settings turned them off THEN the tree is
// rebuilt empty: lists on until now are read again, even off (#4454).
func TestAnUpdateEndEmptiesListsTheSettingsTurnedOff(t *testing.T) {
	eng := newSPOAEngine(context.Background(), t.TempDir(), nil, nil) // no settings: the lists are off
	eng.snap.Store(&spoaSnapshot{global: spoa.NewRadixBuilder[ipMatch]().Build(), lists: true})
	if s := eng.Reload(); s == nil || s.lists || eng.status().Enabled {
		t.Fatalf("Reload = %+v; want the lists rebuilt off", s)
	}
}

// GIVEN SPOA on and a Deny list WHEN pfBlockerNG is switched off THEN HAProxy is told that nothing blocks the list's addresses, as the firewall has
// no table of it then, also after the Update, which leaves the list's file (#6815). WHEN it is switched on again THEN the list blocks again.
func TestNoListAnswersHAProxyWhilePfBlockerNGIsOff(t *testing.T) {
	db := spoaListFiles(t, map[string]string{"deny/Block.Feed_v4.txt": "192.0.2.0/24\n"})
	b := &csBackend{}
	with := func(off bool) map[string]map[string]any {
		return map[string]map[string]any{"spoa": {"enabled": true}, "ingest": {"packageDisabled": off}}
	}
	setSettings(b, with(false))
	eng, _, changed := spoaOver(t, db, b)
	eng.Reload()
	for _, step := range []struct {
		off  bool
		want string
	}{{false, "pfB_Block_v4"}, {true, ""}, {false, "pfB_Block_v4"}} {
		setSettings(b, with(step.off))
		changed()
		for _, when := range []string{"the switch", "the Update"} {
			if got := spoaBlock(t, eng, "192.0.2.1", ""); got != step.want {
				t.Errorf("after %s (package off: %t) %q blocks the address, want %q", when, step.off, got, step.want)
			}
			eng.Reload()
		}
		if got := eng.status().Enabled; got == step.off {
			t.Errorf("the status with the package off %t says enabled %t", step.off, got)
		}
	}
}
