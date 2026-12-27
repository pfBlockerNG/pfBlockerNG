package settings

import (
	"fmt"
	"strings"
	"testing"
)

// skipReply is an adapter read of feeds/ipv4 holding, beside clean group names, two that are empty or another's once stripped,
// and one that strips cleanly.
func skipReply(t *testing.T) string {
	t.Helper()
	feeds, groups := []any{}, []any{}
	group := func(name string, names ...string) {
		entries := []any{}
		for _, n := range names {
			id := fmt.Sprintf("00000000-0000-4000-8000-%012d", len(feeds))
			feeds = append(feeds, map[string]any{"id": id, "name": n, "url": "https://feed.example/" + strings.Trim(n, " !") + ".txt"})
			entries = append(entries, map[string]any{"ref": id})
		}
		groups = append(groups, map[string]any{"name": name, "action": "Deny_Inbound", "entries": entries})
	}
	group("G 1", "A1", "E1")
	group("!!!", "B1")
	group("ab", "C1")
	group("a b", "D1")
	return jsonOf(t, map[string]any{"version": 1, "revision": 7,
		"settings": map[string]any{"feeds/ipv4": map[string]any{"feeds": feeds, "groups": groups}}})
}

// A stored name of a group that is empty or another's once stripped cannot be a setting: Core leaves that group
// out and keeps running, and every write names it with no clean value, so the adapter leaves the stored item as it is
// (owner, 2026-11-29: Core skips it and notifies the user; issue #3977).
func TestALoadLeavesOutAGroupWhoseNameIsEmptyOrTakenOnceStrippedAndKeepsItStored(t *testing.T) {
	f := newFakeAdapter(t, skipReply(t))
	st := loadFake(t, f, 0)

	v := projection(t, get(t, st), "feeds/ipv4").Value
	if got := strings.Join(texts(v, "groups", "name"), ","); got != "G1,ab" {
		t.Errorf("the loaded groups are %s, want G1,ab: !!! is empty and a b is ab's once stripped", got)
	}
	if got := strings.Join(texts(v, "feeds", "name"), ","); got != "A1,E1,B1,C1,D1" {
		t.Errorf("the loaded feeds are %s, want A1,E1,B1,C1,D1: a feed stays without its group", got)
	}
	w := f.lastWrite()
	if want := `"renamed":{"feeds/ipv4":{"name":{"!!!":"","G 1":"G1","a b":""}}}`; !strings.Contains(w, want) {
		t.Errorf("the write-back holds no %s:\n %s", want, w)
	}
}
