package decider

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

func TestDenyAllowZoneRetainsFeedOrderAfterReload(t *testing.T) {
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		{Name: "First", Group: "DNSBL_First", LogFlag: "3", Rows: []string{"||example.org^$denyallow=skip.example.org"}},
		{Name: "Second", Group: "DNSBL_Second", LogFlag: "0", Rows: []string{"||example.org^"}},
	}}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatal(err)
	}
	snap, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"example.org": "3", "sub.example.org": "3", "skip.example.org": "0"} {
		key, entry := zoneMatch(name, snap.zoneDB, snap.listed, false)
		if key != "example.org" || entry == nil || entry.log != want {
			t.Errorf("%s matched %q %+v, want the example.org zone with log flag %q", name, key, entry, want)
		}
	}
}

func TestDenyAllowKeepsRankedFallbacksInAStoredGroupPolicy(t *testing.T) {
	layer := layerOf("p.one", nil, nil)
	layer.Set = dnsbl.Set{
		BuiltinLogFlag: "1", Top1mEnabled: true, Top1m: []string{"popular.example.org"},
		Feeds: []dnsbl.Feed{
			{Name: "First", Group: "DNSBL_First", LogFlag: "3", Top1m: true,
				Rows: []string{".example.org^$denyallow=skip.example.org"}},
			{Name: "Second", Group: "DNSBL_Second", LogFlag: "0", Rows: []string{"||example.org^"}},
		},
	}
	snap := loadedFrom(t, smallSet(), Policies{Layers: []Layer{layer}}).layers[layer.ID]
	if snap == nil {
		t.Fatal("snapshot lost the Group Policy layer")
	}
	for _, query := range []struct {
		name      string
		topOff    bool
		wantFirst bool
	}{
		{name: "child.example.org", wantFirst: true},
		{name: "not-skip.example.org", wantFirst: true},
		{name: "example.org"},
		{name: "skip.example.org"},
		{name: "child.skip.example.org"},
		{name: "popular.example.org"},
		{name: "popular.example.org", topOff: true, wantFirst: true},
	} {
		key, entry := zoneMatch(query.name, snap.zoneDB, snap.listed, query.topOff)
		if key != "example.org" || entry == nil {
			t.Errorf("%+v matched %q %+v, want the example.org zone", query, key, entry)
			continue
		}
		want, log := feedGroup{"Second", "DNSBL_Second"}, "0"
		if query.wantFirst {
			want, log = feedGroup{"First", "DNSBL_First"}, "3"
		}
		if got := snap.feedGroupIndexDB[entry.index]; got != want || entry.log != log {
			t.Errorf("%+v attributed to %+v with log flag %q, want %+v with flag %q", query, got, entry.log, want, log)
		}
	}
}

func TestDenyAllowHostnameCandidatesUseQuerySuffixes(t *testing.T) {
	db := &regexDB{}
	for name, anchor := range map[string]string{
		"other":  "||other.org",
		"parent": "||example.org",
		"child":  "|a.example.org",
	} {
		db.set(name, &regexEntry{mask: newNameMask(anchor), denyAllow: []string{"skip.example.org"}})
	}
	db.set("general", &regexEntry{mask: newNameMask("||ads*.net")})
	if got, want := regexCandidates(db, "a.example.org"), []string{"general", "child", "parent"}; !slices.Equal(got, want) {
		t.Errorf("candidates for a.example.org = %v, want %v", got, want)
	}
	if got, want := regexCandidates(db, "unknown.net"), []string{"general"}; !slices.Equal(got, want) {
		t.Errorf("candidates for unknown.net = %v, want %v", got, want)
	}
}
