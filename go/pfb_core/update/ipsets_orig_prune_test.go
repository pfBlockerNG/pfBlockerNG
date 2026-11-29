package update

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Scenario: ADR-40's prune of the IP feed folder (pfblockerng_apply.inc, "Remove orphaned IP original feed files"): it keys
// on the configuration, never on whether a feed's list exists now, so the IPv4/6 "Last Updated List Summary" stops
// listing a feed the user removed.
// GIVEN a configured feed A with its download, its change-detect probe and its parsed list, and the download
// and fail marker of a feed Z no group names any more
// WHEN the IP sets are built THEN A's files are kept and every file of Z is removed.
func TestTheIPSetsPruneTheDownloadsOfAFeedNoGroupNames(t *testing.T) {
	s := ipTree(t)
	dir := s.FeedDirs["ipv4"]
	parsed(t, s, "A_v4", "192.0.2.1\n")
	kept := []string{"A_v4.orig", "A_v4.md5.orig", "A_v4.parsed.ip"}
	gone := []string{"Z_v4.orig", "Z_v4.fail"}
	for _, name := range append(kept[:2:2], gone...) {
		touch(t, filepath.Join(dir, name), "198.51.100.1\n")
	}
	build(t, s, IPInput{Settings: ipSettings([]any{group("A", "Deny_Both", "deny", "A")}, nil)})
	for _, name := range kept {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v, want kept (feed A is configured)", name, err)
		}
	}
	for _, name := range gone {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v, want removed (no group names feed Z)", name, err)
		}
	}
}
