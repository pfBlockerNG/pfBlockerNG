package update

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #4450: root writes nothing under Core's folders, so the package creates Core's database folder and no folder in it.
// An Update makes the list folders it writes in: one on a fresh install, or after a RAM-disk boot, builds and publishes.
func TestAnUpdateMakesTheListFoldersItWritesIn(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	folders := []string{"original", "dnsbl", "deny", "permit", "match", filepath.Join("match", "generated"), "native", "ET"}
	for _, d := range folders {
		if err := os.RemoveAll(filepath.Join(fx.db, d)); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := fx.run(t, manual()); err != nil {
		t.Fatalf("run = %v, want success", err)
	}

	s := fx.storeOf()
	if got := storeMembers(t, s, "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.1", "93.184.217.1"}) {
		t.Errorf("ip-set/Abuse/ipv4 = %q, want both feeds' addresses", got)
	}
	generation(t, s, dnsbl.FeedPrefix+"D")
	for _, d := range folders {
		if info, err := os.Lstat(filepath.Join(fx.db, d)); err != nil || !info.IsDir() {
			t.Errorf("%s after the Update: %v, want a folder", d, err)
		}
	}
}

// Issue #4450: a fresh install has no GeoIP share to move, and the package no longer makes it, so an Update makes the share
// before Extras downloads into it (the conversion publishes the country folder in it).
func TestAnUpdateMakesTheGeoIPShareItWritesIn(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	if err := os.RemoveAll(fx.geoip); err != nil {
		t.Fatal(err)
	}

	if _, err := fx.run(t, manual()); err != nil {
		t.Fatalf("run = %v, want success", err)
	}

	if info, err := os.Lstat(fx.geoip); err != nil || !info.IsDir() {
		t.Errorf("%s after the Update: %v, want a folder", fx.geoip, err)
	}
}
