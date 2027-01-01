package feedset

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

const (
	idA = "11111111-1111-4111-8111-111111111111"
	idB = "22222222-2222-4222-8222-222222222222"
	idC = "33333333-3333-4333-8333-333333333333"
)

// snapshot is the settings of value as Core's store answers them once it took them, beside others.
func snapshot(t *testing.T, value string, others map[string]map[string]any) map[string]map[string]any {
	t.Helper()
	st, err := settings.Open(t.TempDir(), settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	var given map[string]map[string]json.RawMessage
	if err := json.Unmarshal([]byte(value), &given); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(t.Context(), given); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl"} {
		if out[id], err = st.GetClear(id); err != nil {
			t.Fatal(err)
		}
	}
	for id, values := range others {
		out[id] = values
	}
	return out
}

func feed(id, name, more string) string {
	return fmt.Sprintf(`{"id": %q, "name": %q, "url": "https://%s.example/l"%s}`, id, name, strings.ToLower(name), more)
}

// uses is each group with the names of its lists, as "group: list, list(permit)".
func uses(set Set) []string {
	var out []string
	for _, g := range set.Groups {
		var names []string
		for _, u := range g.Uses {
			name := u.Name
			if u.Mode == "permit" {
				name += "(permit)"
			}
			if u.List.Stem == "" {
				name += "(no stem)"
			}
			names = append(names, name)
		}
		out = append(out, g.Kind+" "+g.Name+": "+strings.Join(names, ", "))
	}
	return out
}

func stems(set Set) []string {
	var out []string
	for _, l := range set.Lists {
		out = append(out, l.Kind+":"+l.Stem)
	}
	return out
}

// A feed of two groups is one list; one that is on in no enabled group is none.
func TestReadGivesEachFeedOnce(t *testing.T) {
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s, %s, %s], "groups": [
		{"name": "One", "action": "Deny_Both", "listClass": "deny", "cidrLimit": 24, "entries": [{"ref": %q}, {"ref": %q}]},
		{"name": "Off", "action": "Disabled", "entries": [{"ref": %q}]},
		{"name": "Two", "action": "Permit_Both", "listClass": "permit", "statesRemoval": false, "entries": [{"ref": %q}, {"ref": %q, "enabled": false}]}]}}`,
		feed(idA, "A", ""), feed(idB, "B", ""), feed(idC, "C", ""), idB, idA, idC, idA, idC), nil), "")
	if got, want := uses(set), []string{"ipv4 One: B, A", "ipv4 Two: A"}; !reflect.DeepEqual(got, want) {
		t.Errorf("groups = %v, want %v", got, want)
	}
	if got, want := stems(set), []string{"ipv4:" + idB, "ipv4:" + idA}; !reflect.DeepEqual(got, want) {
		t.Errorf("lists = %v, want %v", got, want)
	}
	if set.Groups[0].Uses[1].List != set.Groups[1].Uses[0].List {
		t.Error("the two groups do not share the list of A")
	}
	if g := set.Groups[0]; g.CIDRLimit != 24 || g.ListClass != "deny" || g.KeepsStates || !set.Groups[1].KeepsStates {
		t.Errorf("groups = %+v", set.Groups)
	}
}

// Scenario (issue #6582): a download gets each of its two TLS settings, and neither for the other.
func TestReadTheTLSSettingsOfADownload(t *testing.T) {
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s, %s], "groups": [{"name": "G", "action": "Deny_Both", "listClass": "deny", "entries": [{"ref": %q}, {"ref": %q}]}]}}`,
		feed(idA, "A", `, "skipCertificateCheck": true`), feed(idB, "B", `, "allowOldTls": true`), idA, idB), nil), "")
	if a, b := set.Lists[0], set.Lists[1]; !a.SkipCertificateCheck || a.AllowOldTLS || b.SkipCertificateCheck || !b.AllowOldTLS {
		t.Errorf("A = %+v, B = %+v; want the skipped check for A alone and old TLS for B alone", a, b)
	}
}

func TestReadADownload(t *testing.T) {
	sets := map[string]map[string]any{"credentials": {"sets": []any{map[string]any{"id": "one", "values": []any{map[string]any{"name": "key", "value": "s3cret"}}}}}}
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s, %s, %s], "groups": [{"name": "G", "action": "Deny_Both", "listClass": "deny", "entries": [{"ref": %q}, {"ref": %q}, {"ref": %q}]}]}}`,
		feed(idA, "A", `, "state": "hold", "format": "regex", "credentials": "u%40x:p", "preScript": "ip_pre_a.star", "postScript": "ip_post_b.sh", "bindAddress": "192.0.2.1", "bindAddressV6": "2001:db8::1"`),
		`{"id": "`+idB+`", "name": "B", "url": "https://b.example/{key}", "credential": "one", "updateFrequency": "EveryDay"}`,
		`{"id": "`+idC+`", "name": "C", "url": "https://c.example/{key}", "credential": "gone", "updateFrequency": "EveryDay"}`, idA, idB, idC), sets), "")
	a, b, c := set.Lists[0], set.Lists[1], set.Lists[2]
	if a.Origin != Download || a.State != "hold" || !a.Never || a.Format != "regex" || a.Source != "https://a.example/l" || a.Username != "u@x" || a.Password != "p" ||
		a.PreScript != "ip_pre_a.star" || a.PostScript != "ip_post_b.sh" || a.BindAddress != netip.MustParseAddr("192.0.2.1") || a.BindAddressV6 != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("A = %+v", a)
	}
	if b.Never || b.Credential != "one" || b.Request == nil || b.Request.URL != "https://b.example/s3cret" || b.Missing != nil || b.Source != "https://b.example/{key}" {
		t.Errorf("B = %+v", b)
	}
	if c.Missing == nil {
		t.Errorf("C, whose credential set is not there, has a request: %+v", c)
	}
}

// Typed text is no download: it waits for no time and is never on hold. Only its names are looked up.
func TestReadATypedFeed(t *testing.T) {
	typed := func(text, more string) string {
		return fmt.Sprintf(`{"feeds": [{"id": %q, "name": "Mine", "typed": true, "text": %q%s}], "groups": [{"name": "G", "action": "%%s", "entries": [{"ref": %q}]}]}`, idA, text, more, idA)
	}
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/ipv4": %s, "feeds/ipv6": %s, "feeds/dnsbl": %s}`, fmt.Sprintf(typed("192.0.2.1\nwww.example.com", `, "updateFrequency": "01hour"`), "Deny_Both"),
		fmt.Sprintf(typed("2001:db8::1", ""), "Deny_Both"), fmt.Sprintf(typed("www.example.com", ""), "unbound")), nil), "")
	for i, names := range []bool{true, false, false} {
		if l := set.Lists[i]; l.Origin != Typed || l.Text == "" || l.Never || l.Names != names || l.State != "enabled" {
			t.Errorf("%s = %+v, want a typed feed with names: %t", l.Kind, l, names)
		}
	}
}

// A country, an AS number and a category are data that Core has: each is one list for all groups that read it with the same scripts.
func TestReadLocalData(t *testing.T) {
	schedule := map[string]map[string]any{"schedule": {"categoryUpdates": true, "categoryProviders": []any{
		map[string]any{"id": "ut1", "title": "UT1", "selected": true}, map[string]any{"id": "off", "title": "Off", "selected": false}}}}
	set := Read(snapshot(t, `{"feeds/ipv4": {"groups": [
		{"name": "One", "action": "Deny_Both", "entries": [{"kind": "country", "ref": "NL", "name": "Dutch"}, {"kind": "asn", "ref": "AS64500", "name": "Example"}]},
		{"name": "Two", "action": "Deny_Both", "entries": [{"kind": "country", "ref": "NL", "name": "NL"}, {"kind": "asn", "ref": "AS64500", "name": "X", "preScript": "ip_pre_a.star"}]}]},
		"feeds/dnsbl": {"groups": [{"name": "UT1", "action": "unbound", "entries": [
			{"kind": "category", "ref": "ut1/mixed-adult"}, {"kind": "category", "ref": "ut1/games", "action": "permit"}, {"kind": "category", "ref": "off/games"}, {"kind": "category", "ref": "gone/games"}]}]}}`, schedule), "/db")
	if got, want := uses(set), []string{"ipv4 One: Dutch, Example", "ipv4 Two: NL, X", "dnsbl UT1: UT1_mixed_adult, UT1_games(permit)"}; !reflect.DeepEqual(got, want) {
		t.Errorf("groups = %v, want %v", got, want)
	}
	if len(set.Lists) != 5 { // NL once, AS64500 with and without its script, two categories
		t.Fatalf("lists = %v, want 5", stems(set))
	}
	nl, as, scripted, adult := set.Lists[0], set.Lists[1], set.Lists[2], set.Lists[3]
	if nl.Origin != Country || nl.Ref != "NL" || nl.Stem != "country-NL" || as.Origin != ASN || as.Ref != "AS64500" || as.Stem != "asn-AS64500" {
		t.Errorf("country %+v, AS number %+v", nl, as)
	}
	if scripted.Stem == as.Stem || !strings.HasPrefix(scripted.Stem, "asn-AS64500-") || scripted.PreScript != "ip_pre_a.star" {
		t.Errorf("the AS number with a script = %+v, want files of its own", scripted)
	}
	if adult.Origin != Category || adult.Source != "/db/ut1/ut1_mixed_adult" || adult.Stem != "category-ut1-mixed_adult" {
		t.Errorf("category = %+v", adult)
	}
	for _, l := range set.Lists {
		if l.Never || !ValidStem(l.Stem) {
			t.Errorf("%+v is held, or its files cannot be named", l)
		}
	}
	off := map[string]map[string]any{"schedule": {"categoryUpdates": false, "categoryProviders": schedule["schedule"]["categoryProviders"]}}
	if set := Read(snapshot(t, `{"feeds/dnsbl": {"groups": [{"name": "UT1", "action": "unbound", "entries": [{"kind": "category", "ref": "ut1/games"}]}]}}`, off), "/db"); len(set.Lists) != 0 {
		t.Errorf("with DNSBL Category off: %v, want none", stems(set))
	}
}

// The lists of IPv4 and of IPv6 are in one folder, so one country, AS number or feed id has files of its own in each.
func TestReadNamesTheFilesOfEachFamily(t *testing.T) {
	groups := fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "action": "Deny_Both", "entries": [{"ref": %q}, {"kind": "country", "ref": "NL", "name": "NL"}, {"kind": "asn", "ref": "AS64500", "name": "X"}]}]}`, feed(idA, "A", ""), idA)
	set := Read(snapshot(t, `{"feeds/ipv4": `+groups+`, "feeds/ipv6": `+groups+`}`, nil), "")
	files := map[string]bool{}
	for _, l := range set.Lists {
		if files[l.Stem] || !ValidStem(l.Stem) {
			t.Errorf("%s: the files %q are those of another list, or cannot be named", l.ID(), l.Stem)
		}
		files[l.Stem] = true
	}
	if len(files) != 6 {
		t.Errorf("%v, want 6 lists", stems(set))
	}
}

// The caps on regex rules hold for a download that any group uses to deny.
func TestReadDenies(t *testing.T) {
	groups := func(first, second string) string {
		return fmt.Sprintf(`{"feeds/dnsbl": {"feeds": [%s], "groups": [{"name": "One", "action": "unbound", "entries": [{"ref": %q, "action": %q}]}, {"name": "Two", "action": "unbound", "entries": [{"ref": %q, "action": %q}]}]}}`,
			feed(idA, "A", ""), idA, first, idA, second)
	}
	for _, c := range []struct {
		first, second string
		want          bool
	}{{"permit", "permit", false}, {"permit", "deny", true}, {"deny", "permit", true}} {
		if l := Read(snapshot(t, groups(c.first, c.second), nil), "").Lists[0]; l.Denies != c.want {
			t.Errorf("%s and %s: Denies = %t, want %t", c.first, c.second, l.Denies, c.want)
		}
	}
}

// Two sources of a DNSBL group cannot have one name: a category gets another than a feed has, in each group.
func TestReadGivesEachDNSBLListAName(t *testing.T) {
	schedule := map[string]map[string]any{"schedule": {"categoryUpdates": true, "categoryProviders": []any{map[string]any{"id": "ut1", "title": "UT1", "selected": true}}}}
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/dnsbl": {"feeds": [%s, %s], "groups": [{"name": "One", "action": "unbound", "entries": [{"kind": "category", "ref": "ut1/games"}]}, {"name": "Two", "action": "unbound", "entries": [{"ref": %q}, {"kind": "category", "ref": "ut1/games"}]}]}}`,
		feed(idA, "UT1_games", ""), feed(idB, "UT1_games_2", ""), idA), schedule), "/db")
	if got, want := uses(set), []string{"dnsbl One: UT1_games_3", "dnsbl Two: UT1_games, UT1_games_3"}; !reflect.DeepEqual(got, want) {
		t.Errorf("groups = %v, want %v", got, want)
	}
}

// The feeds that keep their copy, on Hold or never updated, are named while no group that is on uses them.
func TestReadNamesTheHeldFeedsWithoutAUse(t *testing.T) {
	feeds := fmt.Sprintf(`{"feeds": [%s, %s, %s], "groups": [{"name": "G", "action": "%%s", "entries": [{"ref": %q}, {"ref": %q}, {"ref": %q, "enabled": false}]}]}`,
		feed(idA, "A", `, "state": "hold"`), feed(idB, "B", `, "updateFrequency": "EveryDay"`), feed(idC, "C", ""), idA, idB, idC)
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/ipv4": %s, "feeds/ipv6": %s}`, fmt.Sprintf(feeds, "Deny_Both"), fmt.Sprintf(feeds, "Disabled")), nil), "")
	if got, want := stems(Set{Lists: set.Held}), []string{"ipv4:" + idC, "ipv6:" + idA + "-v6", "ipv6:" + idC + "-v6"}; !reflect.DeepEqual(got, want) {
		t.Errorf("held = %q, want %q", got, want)
	}
}

func TestValidStem(t *testing.T) {
	for stem, want := range map[string]bool{idA: true, "country-NL_rep": true, "": false, "../x": false, "a.b": false, "a/b": false, "-x": false} {
		if ValidStem(stem) != want {
			t.Errorf("ValidStem(%q) = %t", stem, !want)
		}
	}
}

// GIVEN Custom Sources of each content WHEN the set is read THEN a list says which it is of, and one of domains says nothing.
func TestAListHasTheContentOfItsSource(t *testing.T) {
	own := func(id, name, more string) string {
		return fmt.Sprintf(`{"id": %q, "name": %q, "typed": true%s}`, id, name, more)
	}
	set := Read(snapshot(t, fmt.Sprintf(`{"feeds/dnsbl": {"feeds": [%s, %s, %s], "groups": [{"name": "G", "action": "unbound", "entries": [{"ref": %q}, {"ref": %q}, {"ref": %q}]}]}}`,
		own(idA, "A", `, "content": "regex", "text": "^a"`), own(idB, "B", `, "content": "tlds", "text": "xyz"`), own(idC, "C", `, "text": "c.example"`),
		idA, idB, idC), nil), "")
	got := map[string]string{}
	for _, l := range set.Lists {
		got[l.Name] = l.Content
	}
	if want := map[string]string{"A": "regex", "B": "tlds", "C": ""}; !reflect.DeepEqual(got, want) {
		t.Errorf("contents = %v, want %v", got, want)
	}
}
