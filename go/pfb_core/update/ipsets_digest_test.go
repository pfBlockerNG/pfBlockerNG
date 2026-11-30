package update

import (
	"os"
	"path/filepath"
	"testing"
)

// listsDigest is the combined digest the IP sets wrote beside the list folders (ip_lists.xxhash128), "" before any.
func listsDigest(t *testing.T, s IPSets) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(s.Folders["deny"]), "ip_lists.xxhash128"))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The filterlog daemon attributes a blocked address to the feed list that holds it and caches the answer; it drops the
// cache when the lists' combined digest moves (issue #3977). The digest moves with any list's content, an address that
// moves between two feeds of one alias included (no table changes then), and stays when nothing changed.
func TestTheListsDigestMovesWithAnyListsContentAndOnlyThen(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	settings := ipSettings([]any{group("G", "Deny_Both", "deny", "A", "B")}, nil)
	parsed(t, s, "A_v4", "192.0.2.1\n")
	parsed(t, s, "B_v4", "198.51.100.1\n")
	build(t, s, IPInput{Settings: settings, Changed: map[string]bool{"A_v4": true, "B_v4": true}})
	first := listsDigest(t, s)
	if len(first) != 32 {
		t.Fatalf("the lists' digest is %q, want 32 hex characters", first)
	}

	build(t, s, IPInput{Settings: settings, Changed: map[string]bool{"A_v4": true, "B_v4": true}}) // the same content again
	if got := listsDigest(t, s); got != first {
		t.Errorf("an Update that changed no list moved the digest: %q, then %q", first, got)
	}

	parsed(t, s, "A_v4", "198.51.100.1\n") // the address moves to the other feed: G's set stays the same
	parsed(t, s, "B_v4", "192.0.2.1\n")
	build(t, s, IPInput{Settings: settings, Changed: map[string]bool{"A_v4": true, "B_v4": true}})
	if got := listsDigest(t, s); got == first || len(got) != 32 {
		t.Errorf("an address that moved between two feeds left the digest at %q (was %q)", got, first)
	}
}
