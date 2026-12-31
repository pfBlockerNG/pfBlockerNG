package feedset

import (
	"fmt"
	"slices"
	"testing"
)

// GIVEN a feed with mirrors in settings
// WHEN feedset.Read builds the update set THEN List.Mirrors keeps their order and Sources returns Source followed by Mirrors (#6713).
func TestReadFeedMirrors(t *testing.T) {
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s, %s], "groups": [{"name": "G", "action": "Deny_Both", "listClass": "deny", "entries": [{"ref": %q}, {"ref": %q}]}]}}`,
		feed(idA, "A", `, "mirrors": [{"url": "https://m1.example/l"}, {"url": "https://m2.example/l"}]`),
		feed(idB, "B", ""), idA, idB), nil), "")
	a, b := set.Lists[0], set.Lists[1]
	if !slices.Equal(a.Mirrors, []string{"https://m1.example/l", "https://m2.example/l"}) {
		t.Errorf("A.Mirrors = %v, want [https://m1.example/l https://m2.example/l]", a.Mirrors)
	}
	if !slices.Equal(a.Sources(), []string{"https://a.example/l", "https://m1.example/l", "https://m2.example/l"}) {
		t.Errorf("A.Sources() = %v", a.Sources())
	}
	if len(b.Mirrors) != 0 || !slices.Equal(b.Sources(), []string{"https://b.example/l"}) {
		t.Errorf("B without mirrors: Mirrors=%v Sources=%v", b.Mirrors, b.Sources())
	}
	if got := (&List{Mirrors: []string{"https://m1.example/l"}}).Sources(); got != nil {
		t.Errorf("empty Source.Sources() = %v, want nil", got)
	}
}
