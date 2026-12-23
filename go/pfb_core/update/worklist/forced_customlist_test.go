package worklist

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Scenario Outline: a forced download takes the Custom Lists as the settings hold them (issue #5718)
// GIVEN a list of this frequency and action with a feed and a changed Custom List
// WHEN a manual Update of this scope and force runs
// THEN it runs the Custom List with that force, also in a list set to Never, whose feed stays out, but not for another scope or a
// disabled list.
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
	} {
		for _, force := range []string{"download", "both"} {
			t.Run(c.name+", "+force, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, "http://192.0.2.1/list")
				f.group["customList"], f.group["updateFrequency"], f.group["action"] = "198.51.100.7\n", c.frequency, c.action
				var got []string
				for _, item := range build(t, f.input(Input{Trigger: "manual", Scope: c.scope, Force: force})).Items {
					got = append(got, item.Feed.ID)
					if item.Change.Force != force || item.Stopped != "" {
						t.Errorf("expected %s run with force %s, actual %+v", item.Feed.ID, force, item)
					}
				}
				if !slices.Equal(got, c.want) {
					t.Errorf("expected items %q, actual %q", c.want, got)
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
		want                string
	}{
		{"typed", "198.51.100.7\n", "198.51.100.8\n", false, "198.51.100.8\n"},
		{"of a domain", "old.example\n", "new.example\n", true, "203.0.113.2\n"},
	} {
		for _, force := range []string{"download", "both"} {
			t.Run(c.name+", "+force, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, "http://192.0.2.1/list")
				f.group["updateFrequency"], f.group["whoisConvert"] = "Never", c.resolve
				f.stage.Fetcher.Lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr(map[string]string{"old.example": "203.0.113.1", "new.example": "203.0.113.2"}[host])}, nil
				}
				run := func(text, force string) {
					f.group["customList"] = text
					for _, item := range build(t, f.input(Input{Trigger: "manual", Scope: "ip", Force: force})).Items {
						if item.Feed.Custom {
							f.stage.Run(t.Context(), item.Feed, item.Change)
						}
					}
				}
				run(c.before, "none")
				run(c.after, force)
				got, err := os.ReadFile(filepath.Join(f.dir, "G4_custom_v4.parsed.ip"))
				if err != nil || string(got) != c.want {
					t.Errorf("expected entries %q, actual %q (%v)", c.want, got, err)
				}
			})
		}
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
