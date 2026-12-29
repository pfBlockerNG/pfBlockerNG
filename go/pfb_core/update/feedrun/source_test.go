package feedrun

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

const uuid = "0f5e2c1a-1111-4111-8111-111111111111"

// parsedList is the list that a run published for l.
func parsedList(t *testing.T, s *Stage, l *feedset.List) string {
	t.Helper()
	return readFile(t, filepath.Join(s.Dirs[l.Kind], ListFiles(l)[0]))
}

// Scenario: a country is a list of its own.
// Given the country lists, when a country is taken, then its list of the family is published, the first address of each line as the auto
// parser reads it; a run over the same data makes no new list, and one over new data does; a country that the data does not have keeps its
// last list, and asks for no retry.
func TestACountryIsTakenFromTheCountryData(t *testing.T) {
	stage := testStage(t)
	stage.CountryDir = t.TempDir()
	stage.Fetcher.Policy.LocalDirs = []string{stage.CountryDir}
	l := &feedset.List{Kind: "ipv4", Stem: "country-XX", Name: "XX", Origin: feedset.Country, Ref: "XX", State: "enabled", Format: "auto"}
	data := filepath.Join(stage.CountryDir, "XX_v4.txt")
	for _, step := range []struct{ content, outcome, list string }{
		{"198.51.100.7 203.0.113.9\n", Changed, "198.51.100.7\n"},
		{"198.51.100.7 203.0.113.9\n", Unchanged, "198.51.100.7\n"},
		{"198.51.100.8\n", Changed, "198.51.100.8\n"},
	} {
		writeFile(t, data, step.content)
		if got := stage.Run(t.Context(), l, Job{Ask: Check}); got.Outcome != step.outcome || !got.Answered {
			t.Fatalf("the run over %q = %+v, want %s", step.content, got, step.outcome)
		}
		if list := parsedList(t, stage, l); list != step.list {
			t.Fatalf("the list = %q, want %q", list, step.list)
		}
	}
	if err := os.Remove(data); err != nil {
		t.Fatal(err)
	}
	if got := stage.Run(t.Context(), l, Job{Ask: Check}); got.Outcome != Failed || got.Stage != "data" || got.Reason != "country_not_in_data" {
		t.Errorf("a country the data does not have = %+v, want failed/data/country_not_in_data", got)
	}
	if list := parsedList(t, stage, l); list != "198.51.100.8\n" || stage.ToRetry(l) {
		t.Errorf("the list = %q, to retry %v; want the last one, and no retry", list, stage.ToRetry(l))
	}
}

// Given a country and a Blacklist category with lists, when the file of each is there without content, then the country, for which IPinfo's data
// has no network, has an empty list (issue #291), and the category keeps its last one.
func TestAnEmptyFileEmptiesACountryAlone(t *testing.T) {
	stage := testStage(t)
	stage.CountryDir = t.TempDir()
	stage.Fetcher.Policy.LocalDirs = []string{stage.CountryDir}
	country := &feedset.List{Kind: "ipv4", Stem: "country-XX", Name: "XX", Origin: feedset.Country, Ref: "XX", State: "enabled", Format: "auto"}
	category := &feedset.List{Kind: "dnsbl", Stem: "category-x", Name: "x", Origin: feedset.Category, Ref: "ut1/x", State: "enabled", Format: "auto",
		Source: filepath.Join(stage.CountryDir, "UT1_x")}
	for l, content := range map[*feedset.List]string{country: "198.51.100.7\n", category: "ads.example\n"} {
		data := stage.data(l)
		writeFile(t, data, content)
		if got := stage.Run(t.Context(), l, Job{Ask: Check}); got.Outcome != Changed {
			t.Fatalf("the first run of %s = %+v", l.Stem, got)
		}
		before := parsedList(t, stage, l)
		writeFile(t, data, "")
		got := stage.Run(t.Context(), l, Job{Ask: Check})
		if list := parsedList(t, stage, l); l == country && list != "" || l == category && list != before {
			t.Errorf("%s with an empty file = %+v, the list %q", l.Stem, got, list)
		}
	}
}

// GIVEN a country whose data is gone WHEN a setting that its parse reads changed THEN its saved copy is parsed with it.
func TestACountryWithoutDataFollowsTheSettings(t *testing.T) {
	stage := testStage(t)
	stage.CountryDir = t.TempDir()
	stage.Fetcher.Policy.LocalDirs = []string{stage.CountryDir}
	l := &feedset.List{Kind: "ipv4", Stem: "country-XX", Name: "XX", Origin: feedset.Country, Ref: "XX", State: "enabled", Format: "auto"}
	data := filepath.Join(stage.CountryDir, "XX_v4.txt")
	writeFile(t, data, "10.0.0.1\n93.184.216.1\n")
	if got := stage.Run(t.Context(), l, Job{Ask: Check}); got.Outcome != Changed {
		t.Fatalf("the first run = %+v", got)
	}
	if err := os.Remove(data); err != nil {
		t.Fatal(err)
	}
	stage.ReservedFilter = true
	got := stage.Run(t.Context(), l, Job{Ask: Check})
	if list := parsedList(t, stage, l); !got.Followed || got.Reason != "country_not_in_data" || list != "93.184.216.1\n" {
		t.Errorf("the run = %+v, the list %q; want the list without the private address, and the missing data named", got, list)
	}
}

// Given the ASN data, when an AS number is taken, then its ranges of the family are the list; one that is not in the data, or no data at
// all, keeps the last list and says which it was.
func TestAnASNumberIsTakenFromTheASNData(t *testing.T) {
	stage := testStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	l := &feedset.List{Kind: "ipv4", Stem: "asn-AS64500", Name: "AS64500", Origin: feedset.ASN, Ref: "AS64500", State: "enabled", Format: "auto"}
	run := func(want, reason string) {
		t.Helper()
		if got := stage.Run(t.Context(), l, Job{Ask: Check}); got.Outcome != want || got.Reason != reason {
			t.Fatalf("the run = %+v, want %s %q", got, want, reason)
		}
	}
	run(Failed, "asn_data_missing")
	if _, err := os.Lstat(filepath.Join(stage.Dirs["ipv4"], l.Stem+".parsed.ip")); !os.IsNotExist(err) {
		t.Fatalf("a run without data left a list (%v)", err)
	}
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,Example\n")
	run(Changed, "")
	run(Unchanged, "")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "203.0.113.0,203.0.113.255,AS64501,Other\n")
	run(Failed, "asn_not_in_data")
	if list := parsedList(t, stage, l); list != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the last ranges", list)
	}
}

// GIVEN an AS number with a pre-script WHEN it has no range of the family any more, so that the script leaves no content THEN its list is empty.
func TestAnASNumberWithoutARangeHasAnEmptyListWithAScriptToo(t *testing.T) {
	stage := testStage(t)
	stage.ScriptDirs = []string{t.TempDir()}
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	writeFile(t, filepath.Join(stage.ScriptDirs[0], "ip_pre_own.star"), "def transform(text, family):\n    return [l for l in text.splitlines() if l and not l.startswith('#')]\n")
	l := &feedset.List{Kind: "ipv6", Stem: "asn-AS64500", Name: "AS64500", Origin: feedset.ASN, Ref: "AS64500", State: "enabled", Format: "auto",
		PreScript: "ip_pre_own.star"}
	for data, want := range map[string]string{"2001:db8::,2001:db8::ffff": "2001:db8::/112\n", "198.51.100.0,198.51.100.255": ""} {
		geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example\n")
		stage.Run(t.Context(), l, Job{Ask: Anew})
		geoiptest.WriteASN(t, stage.Fetcher.ASNDB, data+",AS64500,Example\n")
		if got := stage.Run(t.Context(), l, Job{Ask: Anew}); got.Outcome == Failed || parsedList(t, stage, l) != want {
			t.Errorf("%s: the run = %+v, the list %q, want %q", data, got, parsedList(t, stage, l), want)
		}
	}
}

// Given the files of a category provider, when a category is taken, then its domains are the list, and one that the provider no longer has
// keeps its last list.
func TestACategoryIsTakenFromItsProvidersFiles(t *testing.T) {
	stage := testStage(t)
	dir := t.TempDir()
	stage.Fetcher.Policy.LocalDirs = []string{dir}
	l := &feedset.List{Kind: "dnsbl", Stem: "category-ut1-adult", Name: "UT1_adult", Origin: feedset.Category, Ref: "ut1/adult", State: "enabled",
		Format: "auto", Source: filepath.Join(dir, "ut1_adult"), Denies: true}
	writeFile(t, l.Source, "a.example\nb.example\n")
	if got := stage.Run(t.Context(), l, Job{Ask: Check}); got.Outcome != Changed {
		t.Fatalf("the run = %+v, want changed", got)
	}
	if err := os.Remove(l.Source); err != nil {
		t.Fatal(err)
	}
	if got := stage.Run(t.Context(), l, Job{Ask: Check}); got.Outcome != Failed || got.Reason != "category_not_in_data" {
		t.Errorf("a category that is gone = %+v, want category_not_in_data", got)
	}
	if list := parsedList(t, stage, l); list != "[\"d\",\"a.example\"]\n[\"d\",\"b.example\"]\n" {
		t.Errorf("the list = %q, want the last one", list)
	}
}

// names is a stage whose lookups answer from hosts, a name without an entry fails, and the names that it was asked for.
func names(t *testing.T, hosts map[string][]string) (*Stage, func() []string) {
	t.Helper()
	stage := testStage(t)
	asked := make(chan string, 100)
	stage.Fetcher.Lookup = func(_ context.Context, family, host string) ([]netip.Addr, error) {
		asked <- host
		var out []netip.Addr
		for _, a := range hosts[host] {
			if addr := netip.MustParseAddr(a); addr.Is4() == (family == "ip4") {
				out = append(out, addr)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("no answer")
		}
		return out, nil
	}
	return stage, func() []string {
		var out []string
		for len(asked) > 0 {
			out = append(out, <-asked)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
}

func namesFeed(text string) *feedset.List {
	l := typedFeed(text)
	l.Stem, l.Name, l.Names = uuid, "Mine", true
	return &l
}

// Scenario: the domain names of a Custom Source (issue #6130).
// Given a source with addresses and names, when its names are looked up, then the list has its own addresses and those of each name; a name
// that fails keeps its last addresses beside the new ones of the others, and the run says which failed; one that is added is looked up
// though nothing is asked for, and none of the others is; one that is removed leaves with its addresses.
func TestTheNamesOfACustomSourceAreLookedUp(t *testing.T) {
	hosts := map[string][]string{"one.example": {"203.0.113.2", "203.0.113.1"}, "two.example": {"203.0.113.9"}, "three.example": {"203.0.113.7"}}
	stage, asked := names(t, hosts)
	l := namesFeed("198.51.100.1 # mine\nOne.example\ntwo.example\n")
	for _, step := range []struct {
		what    string
		change  func()
		ask     Ask
		outcome string
		asked   []string
		failed  []string
		list    string
	}{
		{"the first run", func() {}, Saved, Changed, []string{"one.example", "two.example"}, nil,
			"198.51.100.1\n203.0.113.1\n203.0.113.2\n203.0.113.9\n"},
		{"the same answers in another order", func() { hosts["one.example"] = []string{"203.0.113.1", "203.0.113.2"} }, Check, Unchanged,
			[]string{"one.example", "two.example"}, nil, "198.51.100.1\n203.0.113.1\n203.0.113.2\n203.0.113.9\n"},
		{"one that fails beside one that moved", func() { hosts["one.example"], hosts["two.example"] = nil, []string{"203.0.113.10"} }, Check, Changed,
			[]string{"one.example", "two.example"}, []string{"one.example"}, "198.51.100.1\n203.0.113.1\n203.0.113.2\n203.0.113.10\n"},
		{"a name that is added", func() { l.Text += "three.example\n" }, Saved, Changed,
			[]string{"three.example"}, nil, "198.51.100.1\n203.0.113.1\n203.0.113.2\n203.0.113.7\n203.0.113.10\n"},
		{"a name that is removed", func() { l.Text = "198.51.100.1\ntwo.example\n" }, Saved, Changed,
			nil, nil, "198.51.100.1\n203.0.113.10\n"},
		{"nothing changed", func() {}, Saved, Unchanged, nil, nil, "198.51.100.1\n203.0.113.10\n"},
	} {
		step.change()
		got := stage.Run(t.Context(), l, Job{Ask: step.ask})
		if got.Outcome != step.outcome || !slices.Equal(got.FailedNames, step.failed) || got.Answered != (step.ask == Check && step.failed == nil) {
			t.Fatalf("%s: the run = %+v, want %s with %q failed, and answered only when every name was", step.what, got, step.outcome, step.failed)
		}
		if names := asked(); !slices.Equal(names, step.asked) {
			t.Errorf("%s: it asked for %q, want %q", step.what, names, step.asked)
		}
		list := strings.Split(parsedList(t, stage, l), "\n")
		want := strings.Split(step.list, "\n")
		slices.Sort(list)
		slices.Sort(want)
		if !slices.Equal(list, want) {
			t.Errorf("%s: the list = %q, want %q", step.what, list, want)
		}
	}
}

// GIVEN a list that was put back after a reboot, without its saved copy
// WHEN a name of it has no answer THEN the list stays whole, as nothing says which of its addresses are the name's; WHEN it has THEN it is made.
func TestAPutBackListStaysUntilItsNamesAnswer(t *testing.T) {
	hosts := map[string][]string{}
	stage, _ := names(t, hosts)
	l := namesFeed("198.51.100.1\none.example\n")
	list := filepath.Join(stage.Dirs["ipv4"], uuid+".parsed.ip")
	writeFile(t, list, "198.51.100.1\n203.0.113.1\n")
	if got := stage.Run(t.Context(), l, Job{}); got.Outcome != Failed || got.Reason != "names_unanswered" || !slices.Equal(got.FailedNames, []string{"one.example"}) {
		t.Fatalf("the run without an answer = %+v, want names_unanswered", got)
	}
	if got := readFile(t, list); got != "198.51.100.1\n203.0.113.1\n" || stage.HasCopy(l) {
		t.Fatalf("the list = %q, with a copy %v; want it as it was", got, stage.HasCopy(l))
	}
	hosts["one.example"] = []string{"203.0.113.2"}
	if got := stage.Run(t.Context(), l, Job{}); got.Outcome != Changed || parsedList(t, stage, l) != "198.51.100.1\n203.0.113.2\n" {
		t.Errorf("the run with an answer = %+v, the list %q", got, parsedList(t, stage, l))
	}
}

// GIVEN a Custom Source whose name has an address WHEN DNSBL blocks that name, and so answers 0.0.0.0 THEN the list keeps the address.
func TestANameThatDNSBLBlocksKeepsItsLastAddresses(t *testing.T) {
	hosts := map[string][]string{"bad.example": {"93.184.216.1"}}
	stage, _ := names(t, hosts)
	stage.ReservedFilter = true
	l := namesFeed("bad.example\n")
	if got := stage.Run(t.Context(), l, Job{Ask: Check}); got.Outcome != Changed {
		t.Fatalf("the run = %+v, want changed", got)
	}
	hosts["bad.example"] = []string{"0.0.0.0", "::"}
	got := stage.Run(t.Context(), l, Job{Ask: Check})
	if list := parsedList(t, stage, l); list != "93.184.216.1\n" || !slices.Equal(got.FailedNames, []string{"bad.example"}) {
		t.Errorf("the run = %+v, the list %q; want the last address and the name reported", got, list)
	}
}

// GIVEN Suppression, which takes private addresses from a list
// WHEN a Custom Source has one that the user typed and a name that resolves to another THEN the typed one stays and the other goes.
func TestSuppressionTakesThePrivateAddressesOfANameOnly(t *testing.T) {
	stage, _ := names(t, map[string][]string{"nas.example": {"10.0.0.9", "93.184.216.1"}})
	stage.ReservedFilter = true
	l := namesFeed("10.0.0.5\nnas.example\n")
	if got := stage.Run(t.Context(), l, Job{}); got.Outcome != Changed {
		t.Fatalf("the run = %+v, want changed", got)
	}
	if list := parsedList(t, stage, l); list != "10.0.0.5\n93.184.216.1\n" {
		t.Errorf("the list = %q, want the typed private address and the public one of the name", list)
	}
}

// GIVEN a Custom Source of names alone WHEN its text is emptied THEN its list is published empty: what the user removed must not stay.
func TestAnEmptiedCustomSourceHasAnEmptyList(t *testing.T) {
	stage, _ := names(t, map[string][]string{"one.example": {"203.0.113.1"}})
	for _, kind := range []string{"ipv4", "dnsbl"} {
		l := namesFeed("one.example\n")
		l.Kind, l.Names = kind, kind == "ipv4"
		if got := stage.Run(t.Context(), l, Job{}); got.Outcome != Changed {
			t.Fatalf("%s: the run = %+v, want changed", kind, got)
		}
		l.Text, l.Names = "", false
		if got := stage.Run(t.Context(), l, Job{}); got.Outcome != Changed {
			t.Fatalf("%s: the run of the empty text = %+v, want changed", kind, got)
		}
		if list := parsedList(t, stage, l); list != "" {
			t.Errorf("%s: the list = %q, want it empty", kind, list)
		}
	}
}

// Scenario: a lookup before an Update.
// Given a source whose names are published, when they are looked up again, then only another answer is a change; a name that fails is none,
// and is named; the lookup writes nothing.
func TestOnlyAnotherAnswerOfANameIsAChange(t *testing.T) {
	hosts := map[string][]string{"one.example": {"203.0.113.1"}}
	stage, _ := names(t, hosts)
	l := namesFeed("one.example\n")
	check := func(what string, want bool, wantFailed ...string) {
		t.Helper()
		if changed, failed := stage.NamesChanged(t.Context(), l); changed != want || !slices.Equal(failed, wantFailed) {
			t.Errorf("%s: changed %v, failed %q; want %v, %q", what, changed, failed, want, wantFailed)
		}
	}
	check("never published", true)
	if got := stage.Run(t.Context(), l, Job{}); got.Outcome != Changed {
		t.Fatalf("the run = %+v", got)
	}
	before := publishedState(t, stage.Dirs["ipv4"])
	check("the same answer", false)
	hosts["one.example"] = nil
	check("a failure", false, "one.example")
	hosts["one.example"] = []string{"203.0.113.2"}
	check("another answer", true)
	if after := publishedState(t, stage.Dirs["ipv4"]); len(after) != len(before) || after[uuid+".orig"] != before[uuid+".orig"] {
		t.Errorf("the lookups changed the folder: %q, was %q", after, before)
	}
}

// GIVEN a feed whose files are named by its ID WHEN it is downloaded THEN its list is there under that name, and its log lines call it by its
// own name.
func TestAFeedsFilesAreNamedByItsID(t *testing.T) {
	stage, feed, source := localStage(t)
	feed.Stem, feed.Name = uuid, "Spamhaus"
	var log strings.Builder
	stage.Log = &log
	stage.Fetcher = &feedfetch.Fetcher{Policy: feedfetch.Policy{LocalDirs: []string{filepath.Dir(source)}}}
	writeFile(t, source, "198.51.100.1\n300.1.1.1\n")
	if got := runs(stage, feed, "none"); got.Outcome != Changed {
		t.Fatalf("the run = %+v", got)
	}
	if list := readFile(t, filepath.Join(stage.Dirs["ipv4"], uuid+".parsed.ip")); list != "198.51.100.1\n" {
		t.Errorf("the list = %q", list)
	}
	if !strings.Contains(log.String(), "[ Spamhaus_v4 ]") || strings.Contains(log.String(), uuid) {
		t.Errorf("the log = %q, want it to name the feed and not its files", log.String())
	}
}
