package settings

import (
	"strings"
	"testing"
)

// A driver hands Core a group name and a feed header as stored (the pfSense one reads config.xml raw). Core strips every
// character that is not a letter, digit or underscore, as the PHP update pass stripped them in config.xml, and writes the
// clean values back once, naming the stored key each clean one came from, so the driver patches the row it stored instead
// of adding a new one without its own keys (issue #3977).
func TestALoadSanitisesStoredNamesAndHeadersAndWritesThemBack(t *testing.T) {
	group := map[string]any{"name": "Pfb Group!", "action": "Deny_Inbound",
		"entries": []any{map[string]any{"header": "Pfb Header!1", "url": "https://feed.example/list"}}}
	f := newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7,
		"settings": map[string]any{"feeds/ipv4": map[string]any{"groups": []any{group}}}}))
	st := loadFake(t, f, 0)

	g := projection(t, get(t, st), "feeds/ipv4").Value["groups"].([]any)[0].(map[string]any)
	if name, header := g["name"], g["entries"].([]any)[0].(map[string]any)["header"]; name != "PfbGroup" || header != "PfbHeader1" {
		t.Errorf("the loaded group is %v with header %v, want PfbGroup with header PfbHeader1", name, header)
	}
	w := f.lastWrite()
	for _, want := range []string{`"op":"write","expectedRevision":7`, `"name":"PfbGroup"`, `"header":"PfbHeader1"`,
		`"renamed":{"feeds/ipv4":{"header":{"Pfb Header!1":"PfbHeader1"},"name":{"Pfb Group!":"PfbGroup"}}}`} {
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
	group := map[string]any{"name": "PfbGroup", "action": "Deny_Inbound",
		"entries": []any{map[string]any{"header": "PfbHeader1", "url": "https://feed.example/list"}}}
	f := newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7,
		"settings": map[string]any{"feeds/ipv4": map[string]any{"groups": []any{group}}}}))
	loadFake(t, f, 0)
	if f.runs() != 1 {
		t.Errorf("the adapter ran %d times for a Load of clean settings, want 1", f.runs())
	}
}
