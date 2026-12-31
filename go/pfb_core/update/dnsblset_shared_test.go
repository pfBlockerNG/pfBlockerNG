package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// The DNSBL set of shared feeds (issue #6119): a feed is parsed once, and any number of groups use its rows.

// sharedDNSBL is the settings of settings.Production with the DNSBL feeds and groups, and the DNSBL Category provider UT1.
func sharedDNSBL(feeds, groups []any, policy map[string]any) map[string]map[string]any {
	return map[string]map[string]any{"feeds/dnsbl": {"feeds": feeds, "groups": groups}, "policy/dnsbl": dnsblPolicy(policy),
		"dns":      {"tldWildcard": false, "pfbDnsEnabled": true},
		"schedule": {"categoryUpdates": true, "categoryProviders": []any{map[string]any{"id": "ut1", "title": "UT1", "selected": true}}}}
}

// entryOf is an entry of a DNSBL group.
func entryOf(kind, ref, action string) map[string]any {
	return map[string]any{"kind": kind, "ref": ref, "action": action, "enabled": true}
}

type manifestFeed struct {
	Feed, Group, LogFlag, Provenance, Mode string
	Top1m                                  bool
}

func manifestFeeds(t *testing.T, s DNSBLSet) []manifestFeed {
	t.Helper()
	var out []manifestFeed
	for _, f := range manifest(t, s.Store)["feed"] {
		out = append(out, manifestFeed{f["feed"].(string), f["group"].(string), f["logFlag"].(string), f["provenance"].(string), f["mode"].(string), f["top1m"].(bool)})
	}
	return out
}

func buildDNSBL(t *testing.T, s DNSBLSet, in DNSBLInput) DNSBLOut {
	t.Helper()
	out, err := s.Build(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// GIVEN a category with an address, of a provider whose title is no word, so that DNSBL leaves the category out
// WHEN the set is built with DNSBLIP on THEN DNSBLIP leaves its addresses out too.
func TestDNSBLIPHasNoAddressesOfAFeedThatDNSBLRefuses(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	for _, stem := range []string{"a", "category-ut1-adult"} {
		staged(t, s, stem, stem+".example")
	}
	touch(t, filepath.Join(s.FeedDir, "a.parsed.v4.ip"), "192.0.2.1\n")
	touch(t, filepath.Join(s.FeedDir, "category-ut1-adult.parsed.v4.ip"), "192.0.2.2\n")
	settings := sharedDNSBL([]any{map[string]any{"id": "a", "name": "A", "state": "enabled", "url": "https://a.example/"}},
		[]any{map[string]any{"name": "G", "action": "unbound", "entries": []any{entryOf("feed", "a", "deny"), entryOf("category", "ut1/adult", "deny")}}},
		map[string]any{"dnsblIpAction": "Alias_Native"})
	settings["schedule"]["categoryProviders"].([]any)[0].(map[string]any)["title"] = "Local Categories"
	buildDNSBL(t, s, DNSBLInput{Settings: settings})
	if feeds := manifestFeeds(t, s); len(feeds) != 1 || feeds[0].Feed != "A" {
		t.Fatalf("DNSBL has %+v, want A alone", feeds)
	}
	if b, err := os.ReadFile(filepath.Join(s.ListDir, "DNSBLIP_v4.txt")); err != nil || string(b) != "192.0.2.1\n" {
		t.Errorf("DNSBLIP_v4 = %q (%v), want the address of A alone", b, err)
	}
}

// Scenario: feeds, categories and Custom Sources in groups
// GIVEN the feed A denied in one group and allowed in another, a category in both an ordinary group and a primary one, and a Custom Source
// WHEN the set is built after A was parsed
// THEN the primary group is first, a group's Custom Source is last and of the user, each use has the action, logging and TOP1M box of its
// own group, a feed has one body, and only the groups of A have changed.
func TestASharedDNSBLFeedIsInEachOfItsGroups(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	staged(t, s, "id-a", "a.example", "b.example")
	staged(t, s, "id-m", "m.example")
	staged(t, s, "category-ut1-mixed_adult", "adult.example")
	settings := sharedDNSBL([]any{sharedFeed("id-a", "A"), typedFeed("id-m", "Mine", "m.example")}, []any{
		uses("Block", "unbound", "", entryOf("feed", "id-m", "deny"), entryOf("feed", "id-a", "deny"), entryOf("category", "ut1/mixed-adult", "deny")),
		uses("Allow", "unbound", "", entryOf("feed", "id-a", "permit"), entryOf("feed", "id-m", "permit")),
		uses("UT1", "unbound", "", entryOf("category", "ut1/mixed-adult", "deny")),
		uses("Off", "Disabled", "", entryOf("feed", "id-a", "deny")),
	}, map[string]any{"groups": []any{
		map[string]any{"name": "Block", "blockResponse": "nxdomain", "logBlocks": false, "primary": false, "top1mFilter": true},
		map[string]any{"name": "Allow", "blockResponse": "null", "logBlocks": true, "primary": false, "top1mFilter": false},
		map[string]any{"name": "UT1", "blockResponse": "nodata", "logBlocks": false, "primary": true, "top1mFilter": false}}})
	out := buildDNSBL(t, s, DNSBLInput{Settings: settings, Changed: map[string]bool{"id-a": true}})
	want := []manifestFeed{
		{"UT1_mixed_adult", "DNSBL_UT1", "6", "feed", "deny", false},
		{"A", "DNSBL_Block", "4", "feed", "deny", true},
		{"UT1_mixed_adult", "DNSBL_Block", "4", "feed", "deny", true},
		{"Mine", "DNSBL_Block", "4", "user", "deny", true},
		{"A", "DNSBL_Allow", "0", "feed", "permit", false},
		{"Mine", "DNSBL_Allow", "0", "user", "permit", false}, // the rank of the DNSBL Whitelist
	}
	if got := manifestFeeds(t, s); !reflect.DeepEqual(got, want) {
		t.Errorf("manifest feed rows\n got %+v\nwant %+v", got, want)
	}
	if got := bodyLines(t, s.Store, dnsbl.FeedPrefix+"A"); !slices.Equal(got, []string{"a.example", "b.example"}) {
		t.Errorf("the body of A = %q, want its rows once", got)
	}
	groups := []apply.Group{{Name: "UT1", Entries: 1}, {Name: "Block", Entries: 4, Changed: true}, {Name: "Allow", Entries: 3, Changed: true}}
	if !reflect.DeepEqual(out.DNSBL.Groups, groups) || len(out.Issues) != 0 {
		t.Errorf("groups = %+v, issues %+v; want %+v and none", out.DNSBL.Groups, out.Issues, groups)
	}
}

// Scenario: a feed has the name of a category
// GIVEN the feed UT1_games, allowed, and the category games of UT1, denied
// WHEN the set is built
// THEN each has the rows of its own, the category under another name.
func TestAFeedWithTheNameOfACategoryDoesNotGetItsRows(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	staged(t, s, "id-a", "feed.example")
	staged(t, s, "category-ut1-games", "category.example")
	settings := sharedDNSBL([]any{sharedFeed("id-a", "UT1_games")}, []any{uses("One", "unbound", "", entryOf("feed", "id-a", "permit")),
		uses("Two", "unbound", "", entryOf("category", "ut1/games", "deny")), uses("Three", "unbound", "", entryOf("category", "ut1/games", "deny"))}, nil)
	out := buildDNSBL(t, s, DNSBLInput{Settings: settings})
	var got []string
	for _, f := range manifestFeeds(t, s) {
		got = append(got, f.Group+" "+f.Feed+" "+f.Mode)
	}
	if want := []string{"DNSBL_One UT1_games permit", "DNSBL_Two UT1_games_2 deny", "DNSBL_Three UT1_games_2 deny"}; !slices.Equal(got, want) {
		t.Errorf("feeds = %q, want %q", got, want)
	}
	if got := bodyLines(t, s.Store, dnsbl.FeedPrefix+"UT1_games"); !slices.Equal(got, []string{"feed.example"}) {
		t.Errorf("the body = %q, want the feed's rows alone", got)
	}
	if got := bodyLines(t, s.Store, dnsbl.FeedPrefix+"UT1_games_2"); !slices.Equal(got, []string{"category.example"}) || len(out.Issues) != 0 {
		t.Errorf("the category's body = %q, issues %+v", got, out.Issues)
	}
	if _, err := os.Stat(filepath.Join(s.FeedDir, "category-ut1-games.parsed.ndjson")); err != nil {
		t.Errorf("the category's files: %v, want them kept: it is configured", err)
	}
}

// Scenario: DNSBLIP and the cleanup read the files of shared feeds
// GIVEN the feed A in two groups with addresses, and the files of a feed no group uses
// WHEN the set is built, and again after A left its groups
// THEN DNSBLIP has A's address once, the unused files go at once, and A's when no group has it.
func TestTheAddressesAndFilesOfASharedDNSBLFeed(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	staged(t, s, "id-a", "a.example")
	staged(t, s, "id-z", "z.example")
	touch(t, filepath.Join(s.FeedDir, "id-a.parsed.v4.ip"), "192.0.2.7\n")
	touch(t, filepath.Join(s.FeedDir, "id-a.orig"), "a.example\n")
	there := func(name string) bool {
		_, err := os.Lstat(filepath.Join(s.FeedDir, name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		return err == nil
	}
	feeds, policy := []any{sharedFeed("id-a", "A"), sharedFeed("id-z", "Z")}, map[string]any{"dnsblIpAction": "Deny_Both"}
	buildDNSBL(t, s, DNSBLInput{Settings: sharedDNSBL(feeds, []any{uses("One", "unbound", "", entryOf("feed", "id-a", "deny")),
		uses("Two", "unbound", "", entryOf("feed", "id-a", "deny"))}, policy)})
	if b, err := os.ReadFile(filepath.Join(s.ListDir, "DNSBLIP_v4.txt")); err != nil || string(b) != "192.0.2.7\n" {
		t.Errorf("DNSBLIP = %q (%v), want A's address once", b, err)
	}
	if !there("id-a.orig") || !there("id-a.parsed.ndjson") || there("id-z.parsed.ndjson") {
		t.Error("want the files of A kept and those of Z removed")
	}
	buildDNSBL(t, s, DNSBLInput{Settings: sharedDNSBL(feeds, []any{uses("One", "unbound", "")}, policy)})
	if there("id-a.orig") || there("id-a.parsed.ndjson") {
		t.Error("the files of A are there, though no group uses it")
	}
}

// Settings of shared feeds that the build cannot take for what they say are refused before a file is removed.
func TestDamagedSettingsOfSharedDNSBLFeedsAreRefused(t *testing.T) {
	t.Parallel()
	for name, damage := range map[string]func(settings map[string]map[string]any){
		"the feeds":   func(m map[string]map[string]any) { m["feeds/dnsbl"]["feeds"] = "x" },
		"a feed's id": func(m map[string]map[string]any) { m["feeds/dnsbl"]["feeds"].([]any)[0].(map[string]any)["id"] = 1 },
		"a group's entries": func(m map[string]map[string]any) {
			delete(m["feeds/dnsbl"]["groups"].([]any)[0].(map[string]any), "entries")
		},
		"an entry's reference": func(m map[string]map[string]any) {
			m["feeds/dnsbl"]["groups"].([]any)[0].(map[string]any)["entries"].([]any)[0].(map[string]any)["ref"] = nil
		},
		"a provider's id": func(m map[string]map[string]any) {
			delete(m["schedule"]["categoryProviders"].([]any)[0].(map[string]any), "id")
		},
	} {
		s := dnsblTree(t)
		staged(t, s, "id-a", "a.example")
		settings := sharedDNSBL([]any{sharedFeed("id-a", "A")}, []any{uses("One", "unbound", "", entryOf("feed", "id-a", "deny"))}, nil)
		buildDNSBL(t, s, DNSBLInput{Settings: settings})
		damage(settings)
		if _, err := s.Build(t.Context(), DNSBLInput{Settings: settings}); err == nil {
			b, _ := json.Marshal(settings)
			t.Errorf("%s: built from %s, want it refused", name, b)
		}
		if _, err := os.Stat(filepath.Join(s.FeedDir, "id-a.parsed.ndjson")); err != nil {
			t.Errorf("%s: %v, want the files of A kept", name, err)
		}
	}
}

// Scenario: Custom Sources of regular expressions and TLDs (issue #6162)
// GIVEN one of each in a group that denies, the first also in one that permits
// WHEN the set is built THEN the manifest and the snapshot have each with the content of its rows, also when the settings have another one now, which
// no parse has followed yet.
func TestTheContentOfASourceReachesTheManifestAndTheSnapshot(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	s.Snapshot = filepath.Join(s.ListDir, "dnsbl.snapshot")
	touch(t, filepath.Join(s.FeedDir, "id-r.parsed.ndjson"), `["regex","000001 ^ads\\. # Ads"]`)
	touch(t, filepath.Join(s.FeedDir, "id-t.parsed.ndjson"), `["tlds","xyz"]`)
	staged(t, s, "id-d", "old.example")
	of := func(id, name, content string) map[string]any {
		f := typedFeed(id, name, "")
		f["content"] = content
		return f
	}
	dns, policy := coretest.Settings()
	settings := sharedDNSBL([]any{of("id-r", "Patterns", "regex"), of("id-t", "TLDs", "tlds"), of("id-d", "Domains", "tlds")}, []any{
		uses("Block", "unbound", "", entryOf("feed", "id-r", "deny"), entryOf("feed", "id-t", "deny"), entryOf("feed", "id-d", "deny")),
		uses("Allow", "unbound", "", entryOf("feed", "id-r", "permit"))}, nil)
	settings["dns"], settings["policy/dnsbl"] = dns, policy
	maps.Copy(policy, dnsblPolicy(nil))
	dns["pfbDnsEnabled"] = true
	out := buildDNSBL(t, s, DNSBLInput{Settings: settings})
	var got []string
	for _, f := range manifest(t, s.Store)["feed"] {
		got = append(got, fmt.Sprint(f["feed"], " ", f["mode"], " ", f["content"]))
	}
	if want := []string{"Patterns deny regex", "TLDs deny tlds", "Domains deny <nil>", "Patterns permit regex"}; !slices.Equal(got, want) {
		t.Errorf("the manifest has %q, want %q", got, want)
	}
	if len(out.Issues) != 0 || out.DNSBL.Regexes == nil || *out.DNSBL.Regexes != 0 {
		t.Errorf("issues %+v, regexes %v; want none and 0: a pattern of a source is an entry of its group", out.Issues, out.DNSBL.Regexes)
	}
}
