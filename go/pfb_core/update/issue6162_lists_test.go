package update

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// permitting adds to settings the group Allow, which permits with a Custom Source of lines, as User_DNSBL_Whitelist does.
func permitting(t *testing.T, s DNSBLSet, settings map[string]map[string]any, lines ...string) map[string]map[string]any {
	t.Helper()
	staged(t, s, "allow", lines...)
	feeds, _ := settings["feeds/dnsbl"]["feeds"].([]any)
	groups, _ := settings["feeds/dnsbl"]["groups"].([]any)
	settings["feeds/dnsbl"] = map[string]any{"feeds": append(slices.Clone(feeds), typedFeed("allow", "Allow_custom", strings.Join(lines, "\n")+"\n")),
		"groups": append(slices.Clone(groups), uses("Allow", "unbound", "", entryOf("feed", "allow", "permit")))}
	return settings
}

// GIVEN an unlock of a name WHEN what permits the name is a downloaded feed, a Custom Source that denies, or a group that only Group Policies use
// THEN an Update keeps the unlock: Baseline's user permits nothing.
func TestABuildKeepsAnUnlockThatNoPermitOfTheUserCovers(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(settings map[string]map[string]any){
		"a downloaded feed": func(settings map[string]map[string]any) {
			feeds := settings["feeds/dnsbl"]["feeds"].([]any)
			feeds[len(feeds)-1] = sharedFeed("allow", "Allow_custom")
		},
		"a source that denies": func(settings map[string]map[string]any) {
			groups := settings["feeds/dnsbl"]["groups"].([]any)
			groups[len(groups)-1] = uses("Allow", "unbound", "", entryOf("feed", "allow", "deny"))
		},
		"a group of policies": func(settings map[string]map[string]any) {
			settings["policy/clients"] = map[string]any{"policies": []any{}, "policyOnlyGroups": []any{map[string]any{"group": "Allow"}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := dnsblTree(t)
			settings := permitting(t, s, dnsblSettings([]any{}, dnsblPolicy(nil)), ".w.example")
			edit(settings)
			buildDNSBL(t, s, DNSBLInput{Settings: settings})
			held := []dnsbl.Unlock{{Domain: "w.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix()}}
			if _, ok, err := dnsbl.SetUnlocks(s.Store, held); !ok || err != nil {
				t.Fatalf("SetUnlocks = %t, %v", ok, err)
			}
			buildDNSBL(t, s, DNSBLInput{Settings: settings})
			if got, err := dnsbl.Unlocks(s.Store); err != nil || !slices.Equal(got, held) {
				t.Errorf("Unlocks = %v, %v; want %v", got, err, held)
			}
		})
	}
}

// GIVEN a Custom Source that several groups use, one of which permits in Baseline WHEN an Update runs, whatever the order of the groups
// THEN the unlock of a name that it permits ends.
func TestABuildEndsAnUnlockThatASharedSourceCovers(t *testing.T) {
	t.Parallel()
	allow, stop := uses("Allow", "unbound", "", entryOf("feed", "allow", "permit")), uses("Stop", "unbound", "", entryOf("feed", "allow", "deny"))
	kids := uses("Kids", "unbound", "", entryOf("feed", "allow", "permit"))
	for name, groups := range map[string][]any{"the permit first": {allow, stop}, "a deny first": {stop, allow}, "a group of policies first": {kids, allow}} {
		t.Run(name, func(t *testing.T) {
			s := dnsblTree(t)
			settings := permitting(t, s, dnsblSettings([]any{}, dnsblPolicy(nil)), ".w.example")
			settings["feeds/dnsbl"]["groups"] = groups
			settings["policy/clients"] = map[string]any{"policies": []any{}, "policyOnlyGroups": []any{map[string]any{"group": "Kids"}}}
			buildDNSBL(t, s, DNSBLInput{Settings: settings})
			held := []dnsbl.Unlock{{Domain: "w.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix()}}
			if _, ok, err := dnsbl.SetUnlocks(s.Store, held); !ok || err != nil {
				t.Fatalf("SetUnlocks = %t, %v", ok, err)
			}
			buildDNSBL(t, s, DNSBLInput{Settings: settings})
			if got, err := dnsbl.Unlocks(s.Store); err != nil || len(got) != 0 {
				t.Errorf("Unlocks = %v, %v; want none", got, err)
			}
		})
	}
}

// GIVEN a Custom Source of TLDs that permits, which another group may use to deny first, WHEN an Update runs THEN the unlock of a name below one of
// them ends.
func TestABuildEndsAnUnlockBelowATLDThatTheUserPermits(t *testing.T) {
	t.Parallel()
	for name, first := range map[string][]any{"alone": nil, "a deny first": {uses("Stop", "unbound", "", entryOf("feed", "allow", "deny"))}} {
		t.Run(name, func(t *testing.T) { endsAnUnlockBelowATLD(t, first) })
	}
}

func endsAnUnlockBelowATLD(t *testing.T, first []any) {
	s := dnsblTree(t)
	settings := permitting(t, s, dnsblSettings([]any{}, dnsblPolicy(nil)), "xyz")
	settings["feeds/dnsbl"]["groups"] = slices.Concat(first, settings["feeds/dnsbl"]["groups"].([]any))
	touch(t, filepath.Join(s.FeedDir, "allow.parsed.ndjson"), `["tlds","xyz"]`)
	buildDNSBL(t, s, DNSBLInput{Settings: settings})
	kept := dnsbl.Unlock{Domain: "shop.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix()}
	covered := kept
	covered.Domain = "shop.xyz"
	if _, ok, err := dnsbl.SetUnlocks(s.Store, []dnsbl.Unlock{covered, kept}); !ok || err != nil {
		t.Fatalf("SetUnlocks = %t, %v", ok, err)
	}
	buildDNSBL(t, s, DNSBLInput{Settings: settings})
	if got, err := dnsbl.Unlocks(s.Store); err != nil || !slices.Equal(got, []dnsbl.Unlock{kept}) {
		t.Errorf("Unlocks = %v, %v; want %v", got, err, kept)
	}
}
