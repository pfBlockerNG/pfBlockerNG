package feedset

import (
	"fmt"
	"slices"
	"testing"
)

// GIVEN a feed with mirrors in settings
// WHEN feedset.Read builds the update set THEN List.Mirrors keeps their order (#6713).
func TestReadFeedMirrors(t *testing.T) {
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s, %s], "groups": [{"name": "G", "action": "Deny_Both", "listClass": "deny", "entries": [{"ref": %q}, {"ref": %q}]}]}}`,
		feed(idA, "A", `, "mirrors": [{"url": "https://m1.example/l"}, {"url": "https://m2.example/l"}]`),
		feed(idB, "B", ""), idA, idB), nil), "")
	a, b := set.Lists[0], set.Lists[1]
	if !slices.Equal(a.Mirrors, []string{"https://m1.example/l", "https://m2.example/l"}) {
		t.Errorf("A.Mirrors = %v, want [https://m1.example/l https://m2.example/l]", a.Mirrors)
	}
	if len(b.Mirrors) != 0 {
		t.Errorf("B without mirrors: Mirrors = %v", b.Mirrors)
	}
}
