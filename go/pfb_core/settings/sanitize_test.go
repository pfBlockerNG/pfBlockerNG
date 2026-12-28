package settings

import (
	"strings"
	"testing"
)

// A driver hands Core a group name as stored (the pfSense one reads config.xml raw). Core strips every
// character that is not a letter, digit or underscore, as the PHP update pass stripped them in config.xml, and writes the
// clean values back once, naming the stored key each clean one came from, so the driver patches the group it stored instead
// of adding a new one without its own keys (issue #3977).
func TestALoadSanitisesStoredGroupNamesAndWritesThemBack(t *testing.T) {
	value := map[string]any{"feeds": []any{map[string]any{"id": feedA, "name": "PfbFeed1", "url": "https://feed.example/list"}},
		"groups": []any{map[string]any{"name": "Pfb Group!", "action": "Deny_Inbound", "entries": []any{map[string]any{"ref": feedA}}}}}
	f := newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7,
		"settings": map[string]any{"feeds/ipv4": value}}))
	st := loadFake(t, f, 0)

	v := projection(t, get(t, st), "feeds/ipv4").Value
	if group := items(v, "groups")[0]["name"]; group != "PfbGroup" {
		t.Errorf("the loaded group is %v, want PfbGroup", group)
	}
	w := f.lastWrite()
	for _, want := range []string{`"op":"write","expectedRevision":7`, `"name":"PfbGroup"`,
		`"renamed":{"feeds/ipv4":{"name":{"Pfb Group!":"PfbGroup"}}}`} {
		if !strings.Contains(w, want) {
			t.Errorf("the write-back holds no %s:\n %s", want, w)
		}
	}
	if f.runs() != 3 {
		t.Errorf("the adapter ran %d times, want the read, the write-back and the read of what it stored", f.runs())
	}
}

// Settings already clean are not written: a Load is one read.
func TestALoadOfCleanNamesWritesNothing(t *testing.T) {
	value := map[string]any{"feeds": []any{map[string]any{"id": feedA, "name": "PfbFeed1", "url": "https://feed.example/list"}},
		"groups": []any{map[string]any{"name": "PfbGroup", "action": "Deny_Inbound", "entries": []any{map[string]any{"ref": feedA}}}}}
	f := newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7,
		"settings": map[string]any{"feeds/ipv4": value}}))
	loadFake(t, f, 0)
	if f.runs() != 1 {
		t.Errorf("the adapter ran %d times for a Load of clean settings, want 1", f.runs())
	}
}
