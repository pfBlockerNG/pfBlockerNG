package update

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Issue #5831: an Update that settles a pending change has built all of it.

func reload() Request { return Request{Trigger: "manual", Scope: "both", Force: "parse"} }

// answer writes the adapter's reply: fx.settings with token, which waits for an apply or not.
func (fx *loopFixture) answer(t *testing.T, token string, waits bool) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"version": 1, "revision": 3, "settings": fx.settings,
		"platform": map[string]any{"pendingToken": token, "pendingApply": waits}})
	if err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.adapterDir, "reply"), string(b))
}

func (fx *loopFixture) mustRun(t *testing.T, req Request) {
	t.Helper()
	if _, err := fx.run(t, req); err != nil {
		t.Fatal(err)
	}
}

// group is the first group of the feeds of kind; an IPv6 one is made, as the fixture has none.
func (fx *loopFixture) group(kind string) map[string]any {
	if fx.settings["feeds/"+kind] == nil {
		fx.settings["feeds/"+kind] = map[string]any{"groups": []any{map[string]any{"name": "Abuse", "action": "Deny_Inbound",
			"listClass": "deny", "updateFrequency": "01hour", "feeds": []any{}}}}
	}
	return fx.settings["feeds/"+kind]["groups"].([]any)[0].(map[string]any)
}

// asns writes the ranges of AS64500 and AS64501, public addresses that end in the octet last.
func (fx *loopFixture) asns(t *testing.T, last string) {
	t.Helper()
	touch(t, filepath.Join(fx.geoip, "asn.csv"), "start_ip,end_ip,asn\n93.184.230."+last+",93.184.230."+last+",AS64500\n"+
		"93.184.231."+last+",93.184.231."+last+",AS64501\n")
}

// published are the entries of the list a run of the feed name published.
func (fx *loopFixture) published(t *testing.T, folder, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fx.db, folder, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// Scenario Outline: a Reload takes a changed typed Custom List
// GIVEN a Custom List that an Update built
// WHEN its text changes, or it is no longer a Domain/AS list, and a Reload of both scopes runs
// THEN its published entries are those of the new text, and the apply carries the token of the change.
func TestAReloadBuildsAChangedTypedCustomList(t *testing.T) {
	for _, tc := range []struct {
		name, kind, folder, list string
		before                   string
		resolved                 bool // before was a Domain/AS list
		first, after, want       string
	}{
		{"IPv4", "ipv4", "original", "Abuse_custom_v4.parsed.ip", "198.51.100.7", false, "198.51.100.7", "198.51.100.8", "198.51.100.8"},
		{"IPv6", "ipv6", "original", "Abuse_custom_v6.parsed.ip", "2001:db8::7", false, "2001:db8::7", "2001:db8::8", "2001:db8::8"},
		{"DNSBL", "dnsbl", "dnsbl", "Ads_custom.parsed.ndjson", "one.example", false, `["d","one.example"]`, "two.example", `["d","two.example"]`},
		{"IPv4, a Domain/AS list before", "ipv4", "original", "Abuse_custom_v4.parsed.ip", "AS64500", true, "93.184.230.1", "198.51.100.8", "198.51.100.8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			fx.asns(t, "1")
			group := fx.group(tc.kind)
			group["customList"] = tc.before
			if tc.resolved {
				group["whoisConvert"] = true
			}
			fx.answer(t, "tok-A", true)
			fx.mustRun(t, manual())
			if got := fx.published(t, tc.folder, tc.list); got != tc.first {
				t.Fatalf("before the change: entries %q, want %q", got, tc.first)
			}
			group["customList"] = tc.after
			delete(group, "whoisConvert")
			fx.answer(t, "tok-B", true)
			fx.mustRun(t, reload())
			if got := fx.published(t, tc.folder, tc.list); got != tc.want {
				t.Errorf("after the Reload: entries %q, want %q", got, tc.want)
			}
			if got := fx.request(t)["pendingToken"]; got != "tok-B" {
				t.Errorf("the Reload's apply carries the token %v, want tok-B", got)
			}
		})
	}
}

// WHEN a Reload of one scope runs THEN it parses the stored text again and settles nothing: the apply Update builds the change.
func TestAOneScopeReloadLeavesAChangedCustomListPending(t *testing.T) {
	fx := newLoopFixture(t)
	fx.group("ipv4")["customList"] = "198.51.100.7"
	fx.answer(t, "tok-A", true)
	fx.mustRun(t, manual())
	fx.group("ipv4")["customList"] = "198.51.100.8"
	fx.answer(t, "tok-B", true)
	fx.mustRun(t, Request{Trigger: "manual", Scope: "ip", Force: "parse"})
	if got := fx.published(t, "original", "Abuse_custom_v4.parsed.ip"); got != "198.51.100.7" {
		t.Errorf("entries %q, want the stored 198.51.100.7", got)
	}
	if got, ok := fx.request(t)["pendingToken"]; ok {
		t.Errorf("the apply carries the token %v, want none", got)
	}
}

// Scenario Outline: a Reload resolves no name, so it leaves a change pending while there is a Domain/AS list
// GIVEN a Custom List that an Update built, and a source whose answer for the same AS number changed since
// WHEN the settings change and a Reload of both scopes runs
// THEN the list's entries stay and the apply carries no token; the apply Update that follows resolves the list and settles the change.
func TestAReloadLeavesAChangePendingBesideADomainASList(t *testing.T) {
	for _, tc := range []struct {
		name, before string
		resolved     bool
		change       func(group map[string]any)
		want         string // after the apply Update
	}{
		{"another AS number", "AS64501", true, func(g map[string]any) { g["customList"] = "AS64500" }, "93.184.230.2"},
		{"a typed list turned into one", "93.184.231.1", false, func(g map[string]any) { g["customList"], g["whoisConvert"] = "AS64500", true }, "93.184.230.2"},
		{"the list as it was", "AS64501", true, func(g map[string]any) { g["feeds"] = g["feeds"].([]any)[:1] }, "93.184.231.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			fx.asns(t, "1")
			group := fx.group("ipv4")
			group["customList"], group["whoisConvert"] = tc.before, tc.resolved
			fx.answer(t, "tok-A", true)
			fx.mustRun(t, manual())
			fx.asns(t, "2")
			tc.change(group)
			fx.answer(t, "tok-B", true)
			fx.mustRun(t, reload())
			if got := fx.published(t, "original", "Abuse_custom_v4.parsed.ip"); got != "93.184.231.1" {
				t.Errorf("after the Reload: entries %q, want 93.184.231.1: a Reload resolves nothing", got)
			}
			if got, ok := fx.request(t)["pendingToken"]; ok {
				t.Errorf("the Reload's apply carries the token %v, want none", got)
			}
			fx.mustRun(t, Request{Trigger: "apply"})
			if got := fx.published(t, "original", "Abuse_custom_v4.parsed.ip"); got != tc.want {
				t.Errorf("after the apply Update: entries %q, want %q", got, tc.want)
			}
			if got := fx.request(t)["pendingToken"]; got != "tok-B" {
				t.Errorf("the apply Update carries the token %v, want tok-B", got)
			}
		})
	}
}

// WHEN nothing waits for an apply, or the Domain/AS list is in a disabled group THEN a Reload carries the token as before.
func TestAReloadCarriesTheTokenWhereNoDomainASChangeCanWait(t *testing.T) {
	for _, tc := range []struct {
		name, action string
		waits        bool
	}{{"nothing waits", "Deny_Inbound", false}, {"a disabled list", "Disabled", true}} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			fx.asns(t, "1")
			group := fx.group("ipv4")
			group["customList"], group["whoisConvert"], group["action"] = "AS64500", true, tc.action
			fx.answer(t, "tok-A", tc.waits)
			fx.mustRun(t, reload())
			if got := fx.request(t)["pendingToken"]; got != "tok-A" {
				t.Errorf("the apply carries the token %v, want tok-A", got)
			}
		})
	}
}

// GIVEN a settings file whose Domain/AS list changed
// WHEN a Reload of both scopes runs THEN the change still waits, and an apply Update settles it.
func TestAReloadLeavesASettingsFilesDomainASChangeWaiting(t *testing.T) {
	fx := newFileFixture(t)
	fx.asns(t, "1")
	group := fx.group("ipv4")
	group["customList"], group["whoisConvert"] = "AS64501", true
	fx.place(t, `"tok-A"`)
	if err := fx.update(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	group["customList"] = "AS64500"
	fx.place(t, `"tok-B"`)
	for _, step := range []struct {
		req   Request
		waits bool
	}{{reload(), true}, {Request{Trigger: "apply"}, false}} {
		if err := fx.update(t, step.req); err != nil {
			t.Fatal(err)
		}
		if got := fx.waits(t); got != step.waits {
			t.Errorf("after the %s Update: the change waits: %t, want %t", step.req.Trigger, got, step.waits)
		}
	}
	if got := fx.published(t, "original", "Abuse_custom_v4.parsed.ip"); got != "93.184.230.1" {
		t.Errorf("entries %q, want 93.184.230.1", got)
	}
}

// Scenario Outline: a forced download of both scopes downloads a new feed of a list updated Never
// GIVEN lists updated Never, one feed of which an Update downloaded
// WHEN a feed is added, the first one's source has new content, and an Update with force download or both runs
// THEN the new feed is published, the first one stays as it was, and the apply carries the token.
func TestAForcedDownloadBuildsANewFeedOfANeverList(t *testing.T) {
	for _, tc := range []struct{ kind, folder, first, second, old, added, addedList string }{
		{"ipv4", "original", "A_v4.parsed.ip", "N_v4.parsed.ip", "93.184.216.1", "93.184.218.1", "93.184.218.1"},
		{"dnsbl", "dnsbl", "D.parsed.ndjson", "N.parsed.ndjson", `["d","ads.example"]`, "new.example", `["d","new.example"]`},
	} {
		for _, force := range []string{"download", "both"} {
			t.Run(tc.kind+", "+force, func(t *testing.T) {
				fx := newLoopFixture(t)
				group := fx.group(tc.kind)
				group["updateFrequency"] = "Never"
				group["feeds"] = group["feeds"].([]any)[:1]
				fx.answer(t, "tok-A", true)
				fx.mustRun(t, manual())
				for _, name := range []string{"A", "D"} {
					touch(t, filepath.Join(fx.src, name+".txt"), "93.184.219.1\nother.example\n")
				}
				touch(t, filepath.Join(fx.src, "N.txt"), tc.added+"\n")
				group["feeds"] = append(slices.Clone(group["feeds"].([]any)),
					map[string]any{"header": "N", "state": "enabled", "url": "file://" + filepath.Join(fx.src, "N.txt")})
				fx.answer(t, "tok-B", true)
				fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: force})
				if got := fx.published(t, tc.folder, tc.first); got != tc.old {
					t.Errorf("the feed downloaded before: entries %q, want %q", got, tc.old)
				}
				if b, err := os.ReadFile(filepath.Join(fx.db, tc.folder, tc.second)); err != nil || strings.TrimSpace(string(b)) != tc.addedList {
					t.Errorf("the new feed: entries %q (%v), want %q", b, err, tc.addedList)
				}
				if got := fx.request(t)["pendingToken"]; got != "tok-B" {
					t.Errorf("the apply carries the token %v, want tok-B", got)
				}
			})
		}
	}
}
