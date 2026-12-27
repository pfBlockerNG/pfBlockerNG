package update

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// The IP sets of shared feeds (issue #6119): a feed is parsed once, and each group makes a list of its own of it.

// shared is the settings of the schema settings.SharedFeeds with the IPv4 feeds and groups.
func shared(feeds, groups []any) map[string]map[string]any {
	return map[string]map[string]any{"policy/ip": {}, "ingest": {"suppression": true}, "feeds/ipv4": {"feeds": feeds, "groups": groups},
		"feeds/ipv6": {"feeds": []any{}, "groups": []any{}}}
}

func sharedFeed(id, name string) map[string]any {
	return map[string]any{"id": id, "name": name, "state": "enabled", "url": "https://example.org/" + name, "format": "auto"}
}

func typedFeed(id, name, text string) map[string]any {
	return map[string]any{"id": id, "name": name, "state": "enabled", "typed": true, "text": text}
}

// uses is a group with the entries: feeds by id, or an entry as it is.
func uses(name, action, class string, entries ...any) map[string]any {
	var out []any
	for _, e := range entries {
		if id, ok := e.(string); ok {
			e = map[string]any{"kind": "feed", "ref": id, "enabled": true}
		}
		out = append(out, e)
	}
	return map[string]any{"name": name, "action": action, "listClass": class, "entries": out}
}

func local(kind, ref, name string) map[string]any {
	return map[string]any{"kind": kind, "ref": ref, "name": name, "enabled": true}
}

func listOf(t *testing.T, s IPSets, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.Folders["deny"], "..", name))
	if err != nil {
		t.Error(err)
	}
	return string(b)
}

// Scenario: one feed in three groups of different classes
// GIVEN the feed A in a Deny, a Permit and a Match group, the last with a Custom Source too
// WHEN the sets are built
// THEN each group's set and list hold A; the record of the groups names the lists, and which is typed; a second Update publishes nothing
// new; and when A changed, all three sets do.
func TestASharedFeedIsInTheSetOfEachOfItsGroups(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "id-a", "192.0.2.1\n")
	parsed(t, s, "id-m", "192.0.2.9\n")
	parsed(t, s, "id-n", "192.0.2.1\n")
	in := IPInput{Settings: shared([]any{sharedFeed("id-a", "A"), typedFeed("id-m", "Mine", "192.0.2.9"), typedFeed("id-n", "Names", "www.example.com")}, []any{
		uses("D", "Deny_Both", "deny", "id-a"), uses("N", "Native", "native", "id-n"), uses("P", "Permit_Both", "permit", "id-a"), uses("M", "Match_Both", "match", "id-m", "id-a")})}
	first := build(t, s, in)
	wantBodies(t, s, in, map[string][]string{"ip-set/D/ipv4": {"192.0.2.1"}, "ip-set/P/ipv4": {"192.0.2.1"}, "ip-set/M/ipv4": {"192.0.2.1", "192.0.2.9"}})
	for _, name := range []string{"deny/D.A_v4.txt", "permit/P.A_v4.txt", "match/M.A_v4.txt"} {
		if got := listOf(t, s, name); got != "192.0.2.1\n" {
			t.Errorf("%s = %q, want the list of A", name, got)
		}
	}
	var groups map[string][]string
	if err := json.Unmarshal([]byte(listOf(t, s, listGroupsFile)), &groups); err != nil {
		t.Fatal(err)
	}
	if want := map[string][]string{"pfB_D_v4": {"deny/D.A_v4"}, "pfB_P_v4": {"permit/P.A_v4"}, "pfB_M_v4": {"match/M.A_v4", "match/M.Mine_v4 typed"}, "pfB_N_v4": {"native/N.Names_v4 resolved"}}; !maps.EqualFunc(groups, want, slices.Equal) {
		t.Errorf("%s = %q, want %q", listGroupsFile, groups, want)
	}
	if again := build(t, s, in); !reflect.DeepEqual(again.Resources, first.Resources) {
		t.Errorf("unchanged Update: %+v, want %+v", again.Resources, first.Resources)
	}
	parsed(t, s, "id-a", "192.0.2.2\n")
	in.Changed = map[string]bool{"id-a": true}
	wantBodies(t, s, in, map[string][]string{"ip-set/D/ipv4": {"192.0.2.2"}, "ip-set/P/ipv4": {"192.0.2.2"}, "ip-set/M/ipv4": {"192.0.2.2", "192.0.2.9"}})
}

// Scenario Outline: the CIDR limit is a step of each group
// GIVEN a feed, an AS number, a country and a Custom Source with the same wide networks, and the global limit 16
// WHEN one group has the limit 12 and another has none of its own
// THEN each group cuts the feed's networks at its own limit, and never those of the AS number, the country and the Custom Source;
// with Suppression off nothing is cut.
func TestEachGroupHasItsOwnCIDRLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		suppression bool
		want        map[string][]string
	}{
		{"with Suppression", true, map[string][]string{
			"ip-set/Own/ipv4": {"20.0.0.0", "20.16.0.0/12"}, "ip-set/Global/ipv4": {"20.0.0.0", "20.16.0.0", "20.32.0.0/16"},
			"ip-set/AS/ipv4": {"21.0.0.0/8"}, "ip-set/Country/ipv4": {"22.0.0.0/8"}, "ip-set/Typed/ipv4": {"23.0.0.0/8"}}},
		{"without", false, map[string][]string{"ip-set/Own/ipv4": {"20.0.0.0/8", "20.16.0.0/12"}, "ip-set/AS/ipv4": {"21.0.0.0/8"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			parsed(t, s, "id-a", "20.0.0.0/8\n20.16.0.0/12\n")
			parsed(t, s, "id-b", "20.0.0.0/8\n20.16.0.0/12\n20.32.0.0/16\n")
			parsed(t, s, "asn-AS64500", "21.0.0.0/8\n")
			parsed(t, s, "country-NL", "22.0.0.0/8\n")
			parsed(t, s, "id-m", "23.0.0.0/8\n")
			own := uses("Own", "Deny_Both", "deny", "id-a")
			own["suppressionCidr"] = int64(12)
			settings := shared([]any{sharedFeed("id-a", "A"), sharedFeed("id-b", "B"), typedFeed("id-m", "Mine", "23.0.0.0/8")}, []any{own,
				uses("Global", "Deny_Both", "deny", "id-b"), uses("AS", "Deny_Both", "deny", local("asn", "AS64500", "Example")),
				uses("Country", "Deny_Both", "deny", local("country", "NL", "NL")), uses("Typed", "Deny_Both", "deny", "id-m")})
			settings["ingest"] = map[string]any{"suppression": tc.suppression, "suppressionCidrV4": int64(16)}
			wantBodies(t, s, IPInput{Settings: settings}, tc.want)
		})
	}
}

// Scenario: a changed limit of a group is applied without a parse
// GIVEN one feed in two groups WHEN the limit of one changes THEN its set alone does.
func TestAChangedCIDRLimitChangesTheSetOfItsGroup(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "id-a", "20.0.0.0/8\n")
	one, two := uses("One", "Alias_Deny", "deny", "id-a"), uses("Two", "Alias_Deny", "deny", "id-a")
	in := IPInput{Settings: shared([]any{sharedFeed("id-a", "A")}, []any{one, two})}
	wantBodies(t, s, in, map[string][]string{"ip-set/One/ipv4": {"20.0.0.0/8"}, "ip-set/Two/ipv4": {"20.0.0.0/8"}})
	two["suppressionCidr"] = int64(24)
	wantBodies(t, s, in, map[string][]string{"ip-set/One/ipv4": {"20.0.0.0/8"}, "ip-set/Two/ipv4": {"20.0.0.0"}})
}

// Scenario: De-Duplication and Suppression with Custom Sources and shared feeds
// GIVEN one feed in two Deny groups, and a Custom Source, typed or with names, that has the same address and a suppressed one
// WHEN the sets are built
// THEN the second group loses the feed's address to the first, the Custom Sources keep theirs, and Suppression opens the one with names alone.
func TestDeduplicationAndSuppressionKnowACustomSource(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "id-a", "20.0.2.1\n")
	parsed(t, s, "id-t", "20.0.2.1\n20.0.3.1\n")
	parsed(t, s, "id-n", "20.0.2.1\n20.0.3.1\n")
	settings := shared([]any{sharedFeed("id-a", "A"), typedFeed("id-t", "Typed", "20.0.2.1\n20.0.3.1"), typedFeed("id-n", "Names", "www.example.com")}, []any{
		uses("One", "Deny_Both", "deny", "id-a"), uses("Two", "Deny_Both", "deny", "id-a"), uses("T", "Deny_Both", "deny", "id-t"), uses("N", "Deny_Both", "deny", "id-n")})
	settings["policy/ip"] = map[string]any{"dedup": true, "suppressionV4": []any{map[string]any{"cidr": "20.0.3.0/24"}}}
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/One/ipv4": {"20.0.2.1"}, "ip-set/Two/ipv4": {},
		"ip-set/T/ipv4": {"20.0.2.1", "20.0.3.1"}, "ip-set/N/ipv4": {"20.0.2.1"}})
}

// Scenario: the files of a feed stay while a group uses it
// GIVEN the feed A in two groups, and the files of a feed no group uses
// WHEN A leaves one group, and then the other
// THEN its files stay the first time and go the second, the list of the group it left goes at once, and the unused files go at once.
func TestTheFilesOfASharedFeedStayWhileAGroupUsesIt(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	dir := s.FeedDirs["ipv4"]
	for _, name := range []string{"id-a.orig", "id-a.fail", "id-z.orig", "id-z.fail"} {
		touch(t, filepath.Join(dir, name), "20.0.2.1\n")
	}
	parsed(t, s, "id-a", "20.0.2.1\n")
	feeds := []any{sharedFeed("id-a", "A"), sharedFeed("id-z", "Z")}
	there := func(path string) bool {
		_, err := os.Lstat(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		return err == nil
	}
	list := func(group string) string { return filepath.Join(s.Folders["deny"], group+".A_v4.txt") }
	for _, step := range []struct {
		groups        []any
		one, two, own bool
	}{
		{[]any{uses("One", "Deny_Both", "deny", "id-a"), uses("Two", "Deny_Both", "deny", "id-a")}, true, true, true},
		{[]any{uses("One", "Deny_Both", "deny", "id-a"), uses("Two", "Deny_Both", "deny")}, true, false, true},
		{[]any{uses("One", "Disabled", "deny", "id-a")}, false, false, false},
	} {
		build(t, s, IPInput{Settings: shared(feeds, step.groups)})
		for path, want := range map[string]bool{list("One"): step.one, list("Two"): step.two, filepath.Join(dir, "id-a.orig"): step.own,
			filepath.Join(dir, "id-a.fail"): step.own, filepath.Join(dir, "id-a.parsed.ip"): step.own, filepath.Join(dir, "id-z.orig"): false, filepath.Join(dir, "id-z.fail"): false} {
			if there(path) != want {
				t.Errorf("%d groups: %s is there: %t, want %t", len(step.groups), path, !want, want)
			}
		}
	}
}

// Scenario: the Match list of a feed keeps the name an Alias Match group knows
// GIVEN the feed A in two Deny groups, and Max with Match for the excluded countries
// WHEN the sets are built THEN there is one Match list, with the rows of both groups.
func TestTheMatchListOfASharedFeedIsOneFile(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	mkdirs(t, generatedDir(s))
	s.Geo = chinaOrUS
	parsed(t, s, "id-a", "198.51.100.1\n198.51.100.2\n")
	settings := shared([]any{sharedFeed("id-a", "A")}, []any{uses("One", "Alias_Deny", "deny", "id-a"), uses("Two", "Alias_Deny", "deny", "id-a")})
	settings["policy/ip"] = map[string]any{"max": true, "maxLimit": int64(1), "countryWhitelistAction": "match", "countryWhitelist": []any{map[string]any{"code": "CN"}}}
	build(t, s, IPInput{Settings: settings})
	rows := "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n"
	wantGenerated(t, s, "two groups", map[string]string{"pfB_Match_Rep_A_v4.txt": rows + rows})
	build(t, s, IPInput{Settings: shared(nil, nil)})
	wantGenerated(t, s, "no group", map[string]string{})
}
