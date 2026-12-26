package settings

import (
	"strings"
	"testing"
)

// skipReply is an adapter read of feeds/ipv4 holding, beside clean values, three that are empty, colliding or reserved once
// stripped, and one header that strips cleanly.
func skipReply(t *testing.T) string {
	t.Helper()
	feed := func(header string) map[string]any {
		return map[string]any{"header": header, "url": "https://feed.example/" + strings.Trim(header, " !") + ".txt"}
	}
	groups := []any{
		map[string]any{"name": "G1", "action": "Deny_Inbound", "entries": []any{feed("A1"), feed("DNSBL IP"), feed("x y")}},
		map[string]any{"name": "!!!", "action": "Deny_Inbound", "entries": []any{feed("B1")}},
		map[string]any{"name": "ab", "action": "Deny_Inbound", "entries": []any{feed("C1")}},
		map[string]any{"name": "a b", "action": "Deny_Inbound", "entries": []any{feed("D1")}},
	}
	return jsonOf(t, map[string]any{"version": 1, "revision": 7,
		"settings": map[string]any{"feeds/ipv4": map[string]any{"groups": groups}}})
}

// A stored name or header that is empty, reserved or another's once stripped cannot be a setting: Core leaves that group or
// feed out and keeps running, and every write names it with no clean value, so the adapter leaves the stored item as it is
// (owner, 2026-11-29: Core skips it and notifies the user; issue #3977).
func TestALoadLeavesOutWhatIsEmptyReservedOrTakenOnceStrippedAndKeepsItStored(t *testing.T) {
	f := newFakeAdapter(t, skipReply(t))
	st := loadFake(t, f, 0)

	groups := projection(t, get(t, st), "feeds/ipv4").Value["groups"].([]any)
	var names, headers []string
	for _, g := range groups {
		names = append(names, g.(map[string]any)["name"].(string))
		for _, feed := range g.(map[string]any)["entries"].([]any) {
			headers = append(headers, feed.(map[string]any)["header"].(string))
		}
	}
	if got := strings.Join(names, ","); got != "G1,ab" {
		t.Errorf("the loaded groups are %s, want G1,ab: !!! is empty and a b is ab's once stripped", got)
	}
	if got := strings.Join(headers, ","); got != "A1,xy,C1" {
		t.Errorf("the loaded headers are %s, want A1,xy,C1: DNSBL IP is reserved once stripped", got)
	}
	w := f.lastWrite()
	if want := `"renamed":{"feeds/ipv4":{"header":{"DNSBL IP":"","x y":"xy"},"name":{"!!!":"","a b":""}}}`; !strings.Contains(w, want) {
		t.Errorf("the write-back holds no %s:\n %s", want, w)
	}
}
