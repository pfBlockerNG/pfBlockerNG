package dnsbl_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// unlockRows are the domains of the manifest's unlock rows, in byte order.
func unlockRows(t *testing.T, store *resources.Store) []string {
	t.Helper()
	var out []string
	for _, row := range body(t, store, dnsbl.ManifestID) {
		var r struct{ Kind, Domain string }
		if err := json.Unmarshal([]byte(row), &r); err != nil {
			t.Fatalf("manifest row %q: %v", row, err)
		}
		if r.Kind == "unlock" {
			out = append(out, r.Domain)
		}
	}
	slices.Sort(out)
	return out
}

func withoutUnlocks(rows []string) []string {
	return slices.DeleteFunc(slices.Clone(rows), func(r string) bool { return strings.Contains(r, `"kind":"unlock"`) })
}

// issue #4264 (owner, 2026-11-24): Core holds the Alerts page's temporary unlocks as the manifest's unlock rows, set by
// republishing the manifest alone, without a whole Update.
func TestSetUnlocksRepublishesTheManifestWithOnlyItsUnlockRowsChanged(t *testing.T) {
	store := resources.Open(t.TempDir())
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}, Unlock: []dnsbl.Unlock{{Domain: "old.example"}}}); err != nil {
		t.Fatal(err)
	}
	before, err := store.Current(dnsbl.ManifestID)
	if err != nil {
		t.Fatal(err)
	}
	rowsBefore := body(t, store, dnsbl.ManifestID)

	generation, ok, err := dnsbl.SetUnlocks(store, []dnsbl.Unlock{{Domain: "b.example", Type: "DNSBL"}, {Domain: "a.example", Type: "DNSBL"}})
	if err != nil || !ok {
		t.Fatalf("SetUnlocks = %v, %v", ok, err)
	}

	after, err := store.Current(dnsbl.ManifestID)
	if err != nil {
		t.Fatal(err)
	}
	if generation != after.Generation || after.Generation <= before.Generation {
		t.Errorf("generation %d, the manifest's %d, before %d: want a new one, answered", generation, after.Generation, before.Generation)
	}
	if got := unlockRows(t, store); !slices.Equal(got, []string{"a.example", "b.example"}) {
		t.Errorf("unlock rows %v, want the domains given, and the earlier one gone", got)
	}
	if got, want := withoutUnlocks(body(t, store, dnsbl.ManifestID)), withoutUnlocks(rowsBefore); !slices.Equal(got, want) {
		t.Errorf("the other rows changed:\n got %v\nwant %v", got, want)
	}
	if string(after.Metadata) != string(before.Metadata) {
		t.Errorf("metadata %s, want %s", after.Metadata, before.Metadata)
	}
}

func TestSetUnlocksWithTheSameDomainsAdvancesNoGeneration(t *testing.T) {
	store := resources.Open(t.TempDir())
	if _, err := dnsbl.Publish(store, dnsbl.Set{}); err != nil {
		t.Fatal(err)
	}
	first, _, err := dnsbl.SetUnlocks(store, []dnsbl.Unlock{{Domain: "a.example", Type: "DNSBL"}})
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := dnsbl.SetUnlocks(store, []dnsbl.Unlock{{Domain: "a.example", Type: "DNSBL"}})
	if err != nil || again != first {
		t.Errorf("the same unlocks again: generation %d (%v), want %d", again, err, first)
	}
}

func TestSetUnlocksWithNoDomainsLocksEveryOne(t *testing.T) {
	store := resources.Open(t.TempDir())
	if _, err := dnsbl.Publish(store, dnsbl.Set{Unlock: []dnsbl.Unlock{{Domain: "a.example"}}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dnsbl.SetUnlocks(store, nil); err != nil {
		t.Fatal(err)
	}
	if got := unlockRows(t, store); len(got) != 0 {
		t.Errorf("unlock rows %v, want none", got)
	}
}

// A publication's metadata is kept byte for byte: a call that changes no unlock row advances no generation either.
func TestSetUnlocksKeepsTheMetadataOfAPublicationWithFeeds(t *testing.T) {
	store := resources.Open(t.TempDir())
	if _, err := dnsbl.Publish(store, dnsbl.Set{Feeds: []dnsbl.Feed{{Name: "F", Group: "G", Rows: []string{"d.example"}}}}); err != nil {
		t.Fatal(err)
	}
	before, err := store.Current(dnsbl.ManifestID)
	if err != nil {
		t.Fatal(err)
	}
	generation, _, err := dnsbl.SetUnlocks(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err := store.Current(dnsbl.ManifestID)
	if err != nil {
		t.Fatal(err)
	}
	if generation != before.Generation || string(after.Metadata) != string(before.Metadata) {
		t.Errorf("generation %d, metadata %s; want %d, %s", generation, after.Metadata, before.Generation, before.Metadata)
	}
}

func TestSetUnlocksWithoutAManifestWritesNothing(t *testing.T) {
	store := resources.Open(t.TempDir())

	_, ok, err := dnsbl.SetUnlocks(store, []dnsbl.Unlock{{Domain: "a.example", Type: "DNSBL"}})

	if err != nil || ok {
		t.Fatalf("SetUnlocks over no manifest = %v, %v; want nothing to unlock in", ok, err)
	}
	if ids, err := store.IDs("dnsbl/"); err != nil || len(ids) != 0 {
		t.Errorf("the store holds %v (%v), want nothing", ids, err)
	}
}

// A publication holds only its set's unlocks: the DNSBL build passes the unexpired ones it keeps (issue #1508).
func TestAPublicationHoldsOnlyItsSetsUnlocks(t *testing.T) {
	store := resources.Open(t.TempDir())
	if _, err := dnsbl.Publish(store, dnsbl.Set{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dnsbl.SetUnlocks(store, []dnsbl.Unlock{{Domain: "a.example", Type: "DNSBL"}}); err != nil {
		t.Fatal(err)
	}

	if _, err := dnsbl.Publish(store, dnsbl.Set{}); err != nil {
		t.Fatal(err)
	}

	if got := unlockRows(t, store); len(got) != 0 {
		t.Errorf("unlock rows after the next publication %v, want none", got)
	}
}

// #3977 (owner, 2026-11-27): Core's set is the Alerts page's source of truth, so it keeps each unlock's type, the label the
// page shows and sends back on Lock, and reads the set back.
func TestUnlocksReadsBackTheDomainsWithTheirTypes(t *testing.T) {
	store := resources.Open(t.TempDir())
	if got, err := dnsbl.Unlocks(store); err != nil || len(got) != 0 {
		t.Fatalf("Unlocks with no manifest = %v, %v; want none", got, err)
	}
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}}); err != nil {
		t.Fatal(err)
	}
	set := []dnsbl.Unlock{{Domain: "b.example", Type: "Python"}, {Domain: "a.example", Type: "DNSBL"}}
	if _, _, err := dnsbl.SetUnlocks(store, set); err != nil {
		t.Fatal(err)
	}
	// the store keeps a resource's members in byte order, so the set comes back in domain order
	want := []dnsbl.Unlock{set[1], set[0]}
	got, err := dnsbl.Unlocks(store)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("Unlocks = %v, %v; want %v", got, err, want)
	}
}

// issue #1508: an unlock ends at its expiry, so the manifest keeps each unlock's expiry, and a build publishes the
// unlocks it is given with theirs.
func TestUnlocksKeepTheirExpiryThroughSetUnlocksAndPublish(t *testing.T) {
	store := resources.Open(t.TempDir())
	set := []dnsbl.Unlock{{Domain: "a.example", Type: "DNSBL", Expires: 1_900_000_000}}
	if _, err := dnsbl.Publish(store, dnsbl.Set{Unlock: set}); err != nil {
		t.Fatal(err)
	}
	if got, err := dnsbl.Unlocks(store); err != nil || !slices.Equal(got, set) {
		t.Fatalf("after Publish Unlocks = %v, %v; want %v", got, err, set)
	}
	set = append(set, dnsbl.Unlock{Domain: "b.example", Type: "Python", Expires: 1_900_000_060})
	if _, _, err := dnsbl.SetUnlocks(store, set); err != nil {
		t.Fatal(err)
	}
	if got, err := dnsbl.Unlocks(store); err != nil || !slices.Equal(got, set) {
		t.Errorf("after SetUnlocks Unlocks = %v, %v; want %v", got, err, set)
	}
}

// issue #1508: EndUnlock ends one unlock, the row with the same domain, type and expiry, and leaves every other row.
func TestEndUnlockEndsOnlyTheUnlockItNames(t *testing.T) {
	store := resources.Open(t.TempDir())
	kept := []dnsbl.Unlock{{Domain: "a.example", Type: "DNSBL", Expires: 1_900_000_060}, {Domain: "b.example", Type: "DNSBL", Expires: 1_900_000_000}}
	if _, err := dnsbl.Publish(store, dnsbl.Set{Unlock: append(slices.Clone(kept), dnsbl.Unlock{Domain: "a.example", Type: "DNSBL", Expires: 1_900_000_000})}); err != nil {
		t.Fatal(err)
	}
	for _, other := range []dnsbl.Unlock{{Domain: "b.example", Type: "Other", Expires: 1_900_000_000}, {Domain: "c.example", Type: "DNSBL", Expires: 1_900_000_000}} {
		if tried, err := dnsbl.EndUnlock(store, other); tried || err != nil {
			t.Errorf("EndUnlock(%v) = %t, %v; want nothing tried: the manifest holds no such unlock", other, tried, err)
		}
	}
	if tried, err := dnsbl.EndUnlock(store, dnsbl.Unlock{Domain: "a.example", Type: "DNSBL", Expires: 1_900_000_000}); !tried || err != nil {
		t.Fatalf("EndUnlock = %t, %v; want the unlock ended", tried, err)
	}
	if got, err := dnsbl.Unlocks(store); err != nil || !slices.Equal(got, kept) {
		t.Errorf("Unlocks = %v, %v; want %v", got, err, kept)
	}
}
