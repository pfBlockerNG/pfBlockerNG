package update

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Scenario: an IP-only Update reuses a DNSBLIP_v6.txt an earlier parser wrote with the unspecified address (issue #4469,
// review round 1)
// GIVEN the combined DNSBLIP_v6.txt the last DNSBL build wrote before the upgrade, holding '::', its expanded spelling
// '0:0:0:0:0:0:0:0' and the loopback '::1'
// WHEN a manual Update of scope ip runs, which builds no DNSBL and takes DNSBLIP's lists as they stand
// THEN ip-set/DNSBLIP/ipv6 holds the loopback '::1' alone, and the apply's request carries no issue for it: neither
// spelling of '::' is a member_refused.
func TestAStandingDNSBLIPv6ListWithTheUnspecifiedAddressRaisesNoMemberRefused(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.db, "DNSBLIP_v6.txt"), "::\n0:0:0:0:0:0:0:0\n::1\n") // the aggregate an earlier parse wrote

	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "ip", Force: "none"}); err != nil {
		t.Fatal(err)
	}
	req := fx.request(t)
	if req["scope"] != "ip" || req["dnsbl"] != nil {
		t.Fatalf("request scope %v dnsbl %v, want an IP-only Update that builds no DNSBL", req["scope"], req["dnsbl"])
	}
	if got := body(t, fx.storeOf(), "ip-set/DNSBLIP/ipv6"); !slices.Equal(got, []string{"::1"}) {
		t.Errorf("ip-set/DNSBLIP/ipv6 body = %q, want [::1]: the loopback kept, the unspecified address dropped", got)
	}
	if issues := jsonText(t, req["issues"]); strings.Contains(issues, "ip-set/DNSBLIP/ipv6") || strings.Contains(issues, "member_refused") {
		t.Errorf("issues = %s, want none for the unspecified address of a standing DNSBLIP list", issues)
	}
}
