package update

import (
	"maps"
	"os"
	"testing"
)

// Which Match lists the state carries into the next Update (issue #5158): a kept list is one the settings still ask for, in
// the meaning it was written in.

// Scenario Outline: the excluded countries' Match list goes with the last Deny feed
// GIVEN the list dMax with ccwhite Match wrote
// WHEN every Deny group is removed or disabled
// THEN the list is removed.
func TestTheExemptMatchListGoesWithTheLastFeed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		groups []any
	}{
		{"removed", []any{}},
		{"disabled", []any{denyOf("A", "Disabled"), denyOf("B", "Disabled")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := matchFixture(t, map[string]any{"dMax": true, "countryWhitelistAction": "match"})
			build(t, s, in)
			wantGenerated(t, s, "before", map[string]string{exemptList: exemptText})
			in.Settings["feeds/ipv4"] = ownFeeds("ipv4", tc.groups)
			build(t, s, in)
			wantGenerated(t, s, "after", map[string]string{})
		})
	}
}

// Scenario Outline: a feed's Match list is not kept in another meaning
// GIVEN a feed's Match list written with the country database there, by Max with ccwhite Match (the excluded country's /24s)
// or by dMax with ccblack Match (the other countries' /24s)
// WHEN the database is missing and the settings change to the other one
// THEN the feed's Match list is removed: the settings ask for a list of other /24s, which cannot be worked out.
func TestAFeedsMatchListIsNotKeptInAnotherMeaning(t *testing.T) {
	t.Parallel()
	maxWhite := map[string]any{"max": true, "countryWhitelistAction": "match"}
	dMaxBlack := map[string]any{"dMax": true, "countryBlacklistAction": "match"}
	for _, tc := range []struct {
		name         string
		before, then map[string]any
		written      map[string]string
	}{
		{"Max with ccwhite Match, then dMax with ccblack Match", maxWhite, dMaxBlack,
			map[string]string{"pfB_Match_Rep_A_v4.txt": "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n"}},
		{"dMax with ccblack Match, then Max with ccwhite Match", dMaxBlack, maxWhite,
			map[string]string{"pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := matchFixture(t, tc.before)
			build(t, s, in)
			wantGenerated(t, s, "before", tc.written)
			s.Geo = nil
			in.Settings["policy/ip"] = matchPolicy(tc.then)
			build(t, s, in)
			wantGenerated(t, s, "after the change without the database", map[string]string{})
		})
	}
}

// Scenario Outline: a feed's Match list the settings no longer ask for goes while the country database is missing
// GIVEN a feed's Match list written with the country database there
// WHEN the database is missing and the action is no longer Match, or Reputation is off
// THEN the list is removed.
func TestAFeedsMatchListGoesWithItsSettingWhileTheDatabaseIsMissing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		before, then map[string]any
	}{
		{"dMax, ccblack Block", map[string]any{"dMax": true, "countryBlacklistAction": "match"},
			map[string]any{"dMax": true, "countryBlacklistAction": "block"}},
		{"Max off", map[string]any{"max": true, "countryWhitelistAction": "match"}, map[string]any{"countryWhitelistAction": "match"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := matchFixture(t, tc.before)
			build(t, s, in)
			if files, err := os.ReadDir(generatedDir(s)); err != nil || len(files) == 0 {
				t.Fatalf("before: match/generated holds %d files, %v; want a list", len(files), err)
			}
			s.Geo = nil
			in.Settings["policy/ip"] = matchPolicy(tc.then)
			build(t, s, in)
			wantGenerated(t, s, "after the change without the database", map[string]string{})
		})
	}
}

// matchPolicy is matchFixture's Reputation policy with the settings of policy.
func matchPolicy(policy map[string]any) map[string]any {
	p := map[string]any{"dedup": true, "dMaxLimit": int64(2), "maxLimit": int64(1), "countryWhitelist": []any{map[string]any{"code": "CN"}}}
	maps.Copy(p, policy)
	return p
}
