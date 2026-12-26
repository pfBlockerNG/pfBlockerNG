package settings

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Issue #5330: a save applies its changes to the configuration as it is when the save starts, as a pfSense page does, so what a page
// stored without Core having read it (its notice failed, or a restore sent none) is not put back.
func TestASaveKeepsWhatChangedSinceCoreLastRead(t *testing.T) {
	b := newRefreshBackend(1, map[string]map[string]any{"dns": {"decisionCacheMax": int64(5000)}, "feedauth": {"user": "alice"}})
	st := storeOver(t, b)
	b.revision = 5
	b.values = map[string]map[string]any{"dns": {"decisionCacheMax": int64(9000), "control": true}, "feedauth": {"user": "alice"}}

	res, err := st.Save(t.Context(), changes(t, `{"feedauth": {"user": "bob"}}`))
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if got := b.values["dns"]; got["decisionCacheMax"] != int64(9000) || got["control"] != true {
		t.Errorf("the save stored decisionCacheMax %v and control %v, want 9000 and true, as they were stored before it", got["decisionCacheMax"], got["control"])
	}
	if got := b.values["feedauth"]["user"]; got != "bob" {
		t.Errorf("the save stored feedauth.user %v, want bob", got)
	}
	if len(res.Projections) != 1 || res.Projections[0].ResourceID != "settings/feedauth" {
		t.Errorf("Result.Projections = %s, want settings/feedauth, the one the save changed", jsonOf(t, res.Projections))
	}
}

// Without that read there is nothing safe to lay the changes over: the save fails and stores nothing.
func TestASaveThatCannotReadTheConfigurationStoresNothing(t *testing.T) {
	b := newRefreshBackend(1, map[string]map[string]any{"dns": {"decisionCacheMax": int64(5000)}})
	st := storeOver(t, b)
	stored := b.values
	for name, spoil := range map[string]func(){
		"the backend fails":              func() { b.readErr = errString("the backend is gone") },
		"the configuration is not valid": func() { b.values = map[string]map[string]any{"dns": {"idnMode": "nonsense"}} },
	} {
		b.readErr, b.values = nil, stored
		spoil()
		_, err := st.Save(t.Context(), changes(t, `{"dns": {"control": true}}`))
		var unavailable *BackendError
		if !errors.As(err, &unavailable) || b.writes != 0 {
			t.Errorf("%s: Save = %v after %d writes, want a *BackendError and no write", name, err, b.writes)
		}
		if snap := get(t, st, "dns"); snap.Revision != 1 || decisionCacheMax(t, st) != int64(5000) {
			t.Errorf("%s: the store holds %s, want the state as it was", name, jsonOf(t, snap))
		}
	}
}

// The migration checks its revision against the configuration as stored: an entry a page added since Core compared the served policy
// is not emptied from the list with the others.
func TestAMigrationStoresNothingWhenTheConfigurationMovedUnderCore(t *testing.T) {
	list := func(cidrs ...string) (entries []any) {
		for _, cidr := range cidrs {
			entries = append(entries, map[string]any{"cidr": cidr})
		}
		return entries
	}
	b := newRefreshBackend(1, map[string]map[string]any{"dns": {"groupPolicy": true, "groupPolicyBypassList": list("192.0.2.1")}})
	st := storeOver(t, b)
	_, compared, err := st.BypassMigrated()
	if err != nil {
		t.Fatal(err)
	}
	b.revision = 5
	b.values = map[string]map[string]any{"dns": {"groupPolicy": true, "groupPolicyBypassList": list("192.0.2.1", "192.0.2.2")}}

	if err := st.MigrateBypass(t.Context(), compared); err != nil || b.writes != 0 {
		t.Errorf("MigrateBypass = %v after %d writes, want nil and no write", err, b.writes)
	}
	if n := len(held(t, st, "dns")["groupPolicyBypassList"].([]any)); n != 2 {
		t.Errorf("the store holds %d entries, want both, for the next Update to migrate", n)
	}
}

// notifierFunc is a Notifier that is a function.
type notifierFunc func()

func (n notifierFunc) Notify(context.Context, []string) error { n(); return nil }

// A notice may take the platform as long as the save has: it is told after the write, so it cannot use up the write's time.
func TestASaveWritesBeforeItNotifies(t *testing.T) {
	b := newRefreshBackend(1, map[string]map[string]any{"dns": {"decisionCacheMax": int64(5000)}})
	var writes []int
	st, err := LoadOn(Platform{Settings: b, Notifier: notifierFunc(func() { writes = append(writes, b.writes) })}, testSchema())
	if err != nil {
		t.Fatal(err)
	}
	st.Report([]string{"a fault not told yet"})
	if _, err := st.Save(t.Context(), changes(t, `{"dns": {"control": true}}`)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(writes, []int{1}) {
		t.Errorf("the notifier was called with %v writes done, want one call, after the write", writes)
	}
}

// A name that a page stored unclean since Core last read is written clean by the save itself, not by a write of its own before it.
func TestASaveWritesOnceWhenItsReadSanitises(t *testing.T) {
	f := newFakeAdapter(t, readReply(t, 7, nil))
	st := loadFake(t, f, 0)
	f.reply(jsonOf(t, map[string]any{"version": 1, "revision": 8, "settings": map[string]any{"feeds/ipv4": map[string]any{"groups": []any{
		map[string]any{"name": "Pfb Group!", "action": "Deny_Inbound", "entries": []any{}}}}}}))
	f.writeReply(`{"version":1,"revision":9}`, readReply(t, 9, map[string]any{"control": true}))
	if _, err := st.Save(t.Context(), changes(t, `{"dns": {"control": true}}`)); err != nil {
		t.Fatal(err)
	}
	if f.runs() != 4 {
		t.Errorf("the adapter ran %d times, want 4: the Load, a read, one write and a read", f.runs())
	}
	if w := f.lastWrite(); !strings.Contains(w, `"control":true`) || !strings.Contains(w, `"renamed":{"feeds/ipv4":{"name":{"Pfb Group!":"PfbGroup"}}}`) {
		t.Errorf("the write holds no change with the stored name beside it: %s", w)
	}
}
