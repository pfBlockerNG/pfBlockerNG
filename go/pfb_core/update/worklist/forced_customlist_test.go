package worklist

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// Scenario Outline: a forced download takes the Custom Lists as the settings hold them (issue #5718)
// GIVEN a list of this frequency and action with a feed and a changed Custom List
// WHEN a manual Update of this scope and force runs
// THEN it runs the Custom List with that force, also in a list set to Never, whose feed runs only for force both, which parses it again
// (issue #5857), but not for another scope or a disabled list.
func TestAForcedDownloadRunsTheCustomLists(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, frequency, action, scope string
		want                           []string
	}{
		{"scope ip", "01hour", "Deny_Inbound", "ip", []string{"ipv4:A_v4", "custom:ipv4:G4"}},
		{"scope both", "01hour", "Deny_Inbound", "both", []string{"ipv4:A_v4", "custom:ipv4:G4"}},
		{"another scope", "01hour", "Deny_Inbound", "dnsbl", nil},
		{"a list set to Never", "Never", "Deny_Inbound", "ip", []string{"custom:ipv4:G4"}},
		{"a disabled list", "01hour", "Disabled", "ip", nil},
		{"DNSBL, scope dnsbl", "01hour", "unbound", "dnsbl", []string{"dnsbl:A", "custom:dnsbl:G4"}},
		{"DNSBL, scope both", "01hour", "unbound", "both", []string{"dnsbl:A", "custom:dnsbl:G4"}},
		{"DNSBL, another scope", "01hour", "unbound", "ip", nil},
		{"DNSBL, a list set to Never", "Never", "unbound", "dnsbl", []string{"custom:dnsbl:G4"}},
	} {
		for _, force := range []string{"download", "both"} {
			t.Run(c.name+", "+force, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, "http://192.0.2.1/list")
				f.group["customList"], f.group["updateFrequency"], f.group["action"] = "198.51.100.7\n", c.frequency, c.action
				in := f.input(Input{Trigger: "manual", Scope: c.scope, Force: force})
				if c.action == "unbound" { // a DNSBL list
					in.Settings["feeds/ipv4"], in.Settings["feeds/dnsbl"] = in.Settings["feeds/dnsbl"], in.Settings["feeds/ipv4"]
					in.Stages = map[string]*feedstage.Stage{"dnsbl": f.stage}
					for _, name := range append(listNames("dnsbl", "A"), "A.orig") { // the feed has its list
						writeFile(t, filepath.Join(f.dir, name), "")
					}
				}
				var got []string
				for _, item := range build(t, in).Items {
					got = append(got, item.Feed.ID)
					if item.Change.Force != force || item.Stopped != "" {
						t.Errorf("expected %s run with force %s, actual %+v", item.Feed.ID, force, item)
					}
				}
				want := c.want
				if c.frequency == "Never" && force == "both" {
					want = append([]string{map[string]string{"ip": "ipv4:A_v4", "dnsbl": "dnsbl:A"}[c.scope]}, want...)
				}
				if !slices.Equal(got, want) {
					t.Errorf("expected items %q, actual %q", want, got)
				}
			})
		}
	}
}

// Scenario Outline: the Custom List of a list set to Never holds the changed entries after a forced download (issue #5718)
// GIVEN a Custom List that an Update built, typed or of a domain
// WHEN its text changes and an Update with force download or both runs
// THEN its published entries are those of the new text.
func TestAForcedDownloadBuildsAChangedCustomList(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, before, after string
		resolve             bool
		first, want         string
	}{
		{"typed", "198.51.100.7\n", "198.51.100.8\n", false, "198.51.100.7\n", "198.51.100.8\n"},
		{"of a domain", "old.example\n", "new.example\n", true, "203.0.113.1\n", "203.0.113.2\n"},
	} {
		for _, force := range []string{"download", "both"} {
			t.Run(c.name+", "+force, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, "http://192.0.2.1/list")
				f.group["updateFrequency"], f.group["whoisConvert"] = "Never", c.resolve
				f.stage.Fetcher.Lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr(map[string]string{"old.example": "203.0.113.1", "new.example": "203.0.113.2"}[host])}, nil
				}
				run := func(text, force, want string) {
					t.Helper()
					f.group["customList"] = text
					for _, item := range build(t, f.input(Input{Trigger: "manual", Scope: "ip", Force: force})).Items {
						if item.Feed.Custom {
							f.stage.Run(t.Context(), item.Feed, item.Change)
						}
					}
					got, err := os.ReadFile(filepath.Join(f.dir, "G4_custom_v4.parsed.ip"))
					if err != nil || string(got) != want {
						t.Errorf("force %s: expected entries %q, actual %q (%v)", force, want, got, err)
					}
				}
				run(c.before, "none", c.first)
				run(c.after, force, c.want)
			})
		}
	}
}

// WHEN a list set to Never has a feed without its saved download, or without its published list, THEN a forced download of the scheduled
// feeds runs it, of both scopes (issue #5831) and of its own (issue #5857), but not of the other one.
func TestAForcedDownloadRunsANeverListsNewFeed(t *testing.T) {
	t.Parallel()
	for scope, want := range map[string]int{"both": 1, "ip": 1, "dnsbl": 0} {
		for _, missing := range []string{".orig", ".parsed.ip"} {
			f := newFixture(t, "http://192.0.2.1/list")
			f.group["updateFrequency"] = "Never"
			if err := os.Remove(f.path(missing)); err != nil {
				t.Fatal(err)
			}
			items := build(t, f.input(Input{Trigger: "manual", Scope: scope, Force: "download"})).Items
			if len(items) != want || want == 1 && items[0].Stopped != "" {
				t.Errorf("scope %s without %s: expected %d items to run, actual %+v", scope, missing, want, items)
			}
		}
	}
}

// WHEN the new domain of a Custom List does not resolve in an Update with force download or both THEN the run fails and leaves the last list
// and a fail marker.
func TestAForcedDownloadKeepsTheLastListOfAFailedDomain(t *testing.T) {
	t.Parallel()
	for _, force := range []string{"download", "both"} {
		t.Run(force, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, "http://192.0.2.1/list")
			f.group["customList"], f.group["updateFrequency"], f.group["whoisConvert"] = "host.example\n", "Never", true
			answer, failure := []netip.Addr{netip.MustParseAddr("203.0.113.1")}, error(nil)
			f.stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) { return answer, failure }
			run := func(force string) feedstage.Result {
				for _, item := range build(t, f.input(Input{Trigger: "manual", Scope: "ip", Force: force})).Items {
					if item.Feed.Custom {
						return f.stage.Run(t.Context(), item.Feed, item.Change)
					}
				}
				t.Fatalf("force %s: expected the Custom List to run", force)
				return feedstage.Result{}
			}
			if r := run("none"); r.Disposition != "changed" {
				t.Fatalf("expected a first list, actual %+v", r)
			}
			answer, failure = nil, errors.New("no such host")
			f.group["customList"] = "gone.example\n" // in a list set to Never the same text is not resolved again (issue #5857)
			if r := run(force); r.Disposition != "failed" || r.Reason != "whois_failed" {
				t.Errorf("expected whois_failed, actual %+v", r)
			}
			got, err := os.ReadFile(filepath.Join(f.dir, "G4_custom_v4.parsed.ip"))
			marker := present(filepath.Join(f.dir, "G4_custom_v4.fail"))
			if err != nil || string(got) != "203.0.113.1\n" || !marker {
				t.Errorf("expected the last list and a fail marker, actual %q (%v), marker %v", got, err, marker)
			}
		})
	}
}

// WHEN a scheduled Update checks a list's feed, and an entry of its Custom List did not resolve in the last Update THEN it runs the
// feed alone: the fail marker of a Custom List asks for no check.
func TestAScheduledCheckLeavesAFailedCustomListAlone(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "http://192.0.2.1/list")
	f.group["customList"], f.group["whoisConvert"] = "host.example\n", true
	writeFile(t, f.path(".fail"), "")
	writeFile(t, filepath.Join(f.dir, "G4_custom_v4.fail"), "")
	if item := onlyItem(t, build(t, f.input(Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}))); item.Feed.ID != "ipv4:A_v4" {
		t.Errorf("expected the feed, actual %+v", item)
	}
}
