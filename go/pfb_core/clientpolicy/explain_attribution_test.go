package clientpolicy

import (
	"net/netip"
	"testing"
	"time"
)

// Issue #6135: Explain reports how the client matched (mac, ip, cidr) and which groups pulled in each policy.
func TestExplainIncludesMatchAttributionAndPolicyGroups(t *testing.T) {
	cfg := Config{
		Users: []User{
			{Name: "Alice", Identifiers: []string{"192.0.2.10", "aa:bb:cc:dd:ee:ff"}},
			{Name: "Bob", Identifiers: []string{"192.0.2.64/26"}},
		},
		Groups: []Group{
			{ID: "g.kids", Name: "Kids", Users: []string{"Alice", "Bob"}},
			{ID: "g.lan", Name: "LAN", Networks: []string{"192.0.2.0/24"}},
		},
		Policies: []Policy{
			{ID: "p.kids", Name: "Kids", Enabled: true, Groups: []string{"g.kids", "g.lan"}},
		},
	}
	gen, errs := Compile(cfg, Platform{}, time.UTC)
	if len(errs) > 0 {
		t.Fatalf("Compile: %v", errs)
	}
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	byMAC := gen.Explain(netip.MustParseAddr("198.51.100.5"), "aa:bb:cc:dd:ee:ff", now)
	if byMAC.MatchedBy != "mac" {
		t.Errorf("byMAC.MatchedBy = %q, want mac", byMAC.MatchedBy)
	}
	if got := byMAC.PolicyGroups["p.kids"]; len(got) != 1 || got[0] != "g.kids" {
		t.Errorf("byMAC.PolicyGroups[p.kids] = %v, want [g.kids]", got)
	}

	byIP := gen.Explain(netip.MustParseAddr("192.0.2.10"), "", now)
	if byIP.MatchedBy != "ip" {
		t.Errorf("byIP.MatchedBy = %q, want ip", byIP.MatchedBy)
	}
	if got := byIP.PolicyGroups["p.kids"]; len(got) != 2 || got[0] != "g.kids" || got[1] != "g.lan" {
		t.Errorf("byIP.PolicyGroups[p.kids] = %v, want [g.kids g.lan]", got)
	}

	byCIDR := gen.Explain(netip.MustParseAddr("192.0.2.70"), "", now)
	if byCIDR.MatchedBy != "cidr" {
		t.Errorf("byCIDR.MatchedBy = %q, want cidr", byCIDR.MatchedBy)
	}

	groupOnly := gen.Explain(netip.MustParseAddr("192.0.2.200"), "", now)
	if groupOnly.User != "" || groupOnly.MatchedBy != "cidr" {
		t.Errorf("groupOnly = (user=%q, matchedBy=%q), want ('', 'cidr')", groupOnly.User, groupOnly.MatchedBy)
	}

	unmatched := gen.Explain(netip.MustParseAddr("198.51.100.99"), "", now)
	if unmatched.MatchedBy != "" || len(unmatched.PolicyGroups) != 0 {
		t.Errorf("unmatched = (matchedBy=%q, policyGroups=%v), want empty", unmatched.MatchedBy, unmatched.PolicyGroups)
	}
}
