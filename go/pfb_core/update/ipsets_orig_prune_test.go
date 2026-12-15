package update

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Scenario: ADR-40's prune of the IP feed folder (pfblockerng_apply.inc, "Remove orphaned IP original feed files"): it keys
// on the configuration, never on whether a feed's list exists now, so no file of a feed the user removed outlives it.
// GIVEN a configured feed A with its download, its change-detect probe, its change stamp and its parsed list, and the
// download, change stamp and fail marker of a feed Z no group names any more
// WHEN the IP sets are built THEN A's files are kept and every file of Z is removed.
func TestTheIPSetsPruneTheDownloadsOfAFeedNoGroupNames(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	dir := s.FeedDirs["ipv4"]
	parsed(t, s, "A_v4", "192.0.2.1\n")
	kept := []string{"A_v4.orig", "A_v4.md5.orig", "A_v4.orig.changed", "A_v4.parsed.ip"}
	gone := []string{"Z_v4.orig", "Z_v4.orig.changed", "Z_v4.fail"}
	for _, name := range append(kept[:3:3], gone...) {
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

// Scenario: the prune of the IP feed folder leaves the baselines another stage keeps there, as the prune of the list
// folders does: a GeoIP continent's (the GeoIP stage's) and DNSBLIP's while the caller does not supply it.
// GIVEN the baselines of the Africa continent and of DNSBLIP, and the download of a feed Z no group names
// WHEN the IP sets are built with no GeoIP set (the GeoIP stage returned nothing) and no DNSBLIP
// THEN both baselines are kept and Z's download is removed.
func TestTheIPSetsPruneLeavesTheGeoIPAndDNSBLIPBaselines(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	dir := s.FeedDirs["ipv4"]
	kept := []string{"pfB_Africa_v4.orig", "pfB_Africa_v6.orig", "DNSBLIP_v4.orig"}
	for _, name := range append(slices.Clone(kept), "Z_v4.orig") {
		touch(t, filepath.Join(dir, name), "198.51.100.1\n")
	}
	build(t, s, IPInput{Settings: ipSettings(nil, nil)})
	for _, name := range kept {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v, want kept (another stage's baseline)", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "Z_v4.orig")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Z_v4.orig: %v, want removed (no group names feed Z)", err)
	}
}
