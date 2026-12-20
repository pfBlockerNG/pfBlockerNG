package ipset

import (
	"slices"
	"testing"
)

// A later feed's /24 survives two earlier /25 halves, while a host inside them is pruned: a row is covered only by ONE
// earlier network at least as wide as itself (pfb_cidr_dedup with grepcidr 2.0, issue #3606), never by a union of narrower ones.
func TestRecomputeKeepsARowItsEarlierHalvesOnlyCoverTogether(t *testing.T) {
	out := Recompute(RecomputeIn{Family: V4, Dedup: true, Feeds: []Feed{
		{Name: "X_v4", Text: "1.2.3.0/25\n1.2.3.128/25\n"},
		{Name: "Y_v4", Text: "1.2.3.0/24\n1.2.3.7\n1.2.4.0/24\n"},
	}})
	if want, got := []string{"1.2.3.0/24", "1.2.4.0/24"}, out.Lists[1].Lines; !slices.Equal(want, got) {
		t.Errorf("Y_v4: expected %q, actual %q", want, got)
	}
}

// A Reputation limit of 0 is no limit set (#4596): the legacy PHP read "" and "0" as unset and the shell's `count > "x"` found
// no offender, so no Reputation pass may widen a listed host to its /24.
func TestAReputationLimitOfZeroWidensNoHost(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    Settings
	}{
		{"pMax", Settings{PRep: true, PMax: 0}},
		{"pMax with dedup", Settings{Dup: true, PRep: true, PMax: 0}},
		{"dMax with the legacy pMax pass", Settings{DRep: true, PRep: true, PMax: 0, DMax: 0}},
		{"dMax, outside-country block", Settings{DRep: true, DMax: 0, CCBlack: "block", Geo: usGeo}},
		{"per-feed Max, outside-country block", Settings{Rep: true, Max: 0, CCBlack: "block", Geo: usGeo}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewPipeline(PipelineConfig{Settings: tc.s, Feeds: []PipelineFeed{
				{Name: "Abuse_v4", Alias: "Abuse", Text: "198.51.100.7\n198.51.100.8\n203.0.113.9\n"},
			}})
			var rows []string
			for _, l := range p.Pass([]string{"Abuse_v4"}, nil).Deny {
				rows = append(rows, l.Lines...)
			}
			if want := []string{"198.51.100.7", "198.51.100.8", "203.0.113.9"}; !slices.Equal(want, rows) {
				t.Errorf("limit 0: expected deny rows %q, actual %q", want, rows)
			}
		})
	}
}

// The legacy pMax pass with a limit of 0 finds no offender, so it applies nothing and leaves the masterfile as it is (#4596).
func TestPMaxWithALimitOfZeroAppliesNothing(t *testing.T) {
	out := PMax([]Feed{{Name: "Abuse_v4", Text: "198.51.100.7\n198.51.100.9\n"}}, []string{"Abuse_v4 198.51.100.7", "Abuse_v4 198.51.100.9"}, 0, "", false)
	if want := []string{"Abuse_v4 198.51.100.7", "Abuse_v4 198.51.100.9"}; out.Applied || !slices.Equal(want, out.Master) {
		t.Errorf("limit 0: expected nothing applied and master %q, actual applied %t and master %q", want, out.Applied, out.Master)
	}
}
