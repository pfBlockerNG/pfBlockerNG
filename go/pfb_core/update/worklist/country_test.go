package worklist

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// countryFixture is a group updated each hour whose entry is the country NL, built once, in country data that has DE too.
func countryFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, "")
	f.country("NL")
	f.stage.Paths.GeoIPDir = t.TempDir()
	f.stage.Fetcher.Policy.LocalDirs = append(f.stage.Fetcher.Policy.LocalDirs, f.stage.Paths.GeoIPDir)
	writeFile(t, filepath.Join(f.stage.Paths.GeoIPDir, "NL_v4.txt"), "5.6.7.8\n")
	writeFile(t, filepath.Join(f.stage.Paths.GeoIPDir, "DE_v4.txt"), "9.10.11.12\n")
	f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "none", PendingFeeds: []string{"ipv4:A_v4"}})
	f.wantList(t, "before", "5.6.7.8\n")
	return f
}

// #6124: a country follows the GeoIP data and not the frequency of its group: a scheduled Update leaves it alone, named or not, and a manual
// one reuses its list.
func TestACountryHasNoFrequency(t *testing.T) {
	for name, in := range map[string]Input{
		"a quarter hour": {Trigger: "scheduled"},
		"named":          {Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}},
		"a retry":        {Trigger: "retry"},
	} {
		f := countryFixture(t)
		if plan := build(t, f.input(in)); len(plan.Items) != 0 {
			t.Errorf("%s: items %+v, want none", name, plan.Items)
		}
	}
	f := countryFixture(t)
	if item := onlyItem(t, build(t, f.input(Input{Trigger: "manual", Scope: "ip", Force: "none"}))); item.Change.Verdict != feedstage.VerdictUnchanged {
		t.Errorf("a manual Update: %+v, want the list reused", item)
	}
}

// #6124: what changes a country in the settings builds it in the next apply.
func TestAChangedCountryIsBuiltByTheApply(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(f *fixture)
		want   string
	}{
		"another code": {func(f *fixture) { f.country("DE") }, "9.10.11.12\n"},
		"switched off and on after its files went": {func(f *fixture) {
			for _, suffix := range append(feedfetch.DigestSuffixes(), ".orig", ".parsed.ip") {
				_ = removeIfExists(f.path(suffix))
			}
		}, "5.6.7.8\n"},
	} {
		f := countryFixture(t)
		tc.change(f)
		f.update(t, Input{Trigger: "apply"})
		f.wantList(t, name, tc.want)
	}
}

// #6124: a feed that takes the name of a country, or a country that of a feed, starts without the other's list.
func TestAnEntryOfTheOtherKindStartsAnew(t *testing.T) {
	server := listServer(t, "1.1.1.1\n")
	f := countryFixture(t)
	f.row()["kind"], f.row()["code"], f.row()["url"] = "feed", "", server
	f.update(t, Input{Trigger: "apply"})
	f.wantList(t, "a feed instead of the country", "1.1.1.1\n")
	f.country("NL")
	f.update(t, Input{Trigger: "apply"})
	f.wantList(t, "a country instead of the feed", "5.6.7.8\n")
}

func listServer(t *testing.T, list string) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(list)) }))
	t.Cleanup(srv.Close)
	return srv.URL + "/list"
}
