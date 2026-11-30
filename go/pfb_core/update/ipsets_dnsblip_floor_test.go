package update

import (
	"path/filepath"
	"slices"
	"testing"
)

// Scenario: the IP tab's global IPv4 Suppression CIDR Limit clamps a range a DNSBL feed adds to DNSBLIP (issue #3413).
// Today's pass parses DNSBLIP_v4.txt as an IP feed, so the limit holds for DNSBLIP as for any feed, and an IP Update
// applies a changed limit to it.
//
// GIVEN DNSBLIP's list holds 83.246.7.0/16 and Suppression is on
// WHEN the limit is Disabled THEN the /16 is published (canonically, 83.246.0.0/16)
// WHEN the limit becomes 17 and the next Update finds the list unchanged THEN the /16 is clamped to its bare host.
func TestTheSuppressionCIDRLimitClampsAWideDNSBLIPRange(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	source := filepath.Join(filepath.Dir(s.StateDir), "DNSBLIP_v4.source")
	touch(t, source, "83.246.7.0/16\n")
	dnsblip := func(changed bool) []GeoSet {
		return []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: source,
			Changed: changed}}
	}
	settings := ipSettings(nil, nil)
	settings["ingest"]["suppressionCidrV4"] = int64(0)
	build(t, s, IPInput{Settings: settings, DNSBLIP: dnsblip(true)})
	if got := body(t, s.Store, "ip-set/DNSBLIP/ipv4"); !slices.Equal(got, []string{"83.246.0.0/16"}) {
		t.Fatalf("limit Disabled: DNSBLIP = %q, want [83.246.0.0/16]", got)
	}

	settings["ingest"]["suppressionCidrV4"] = int64(17)
	build(t, s, IPInput{Settings: settings, DNSBLIP: dnsblip(false)})
	if got := body(t, s.Store, "ip-set/DNSBLIP/ipv4"); !slices.Equal(got, []string{"83.246.7.0"}) {
		t.Errorf("limit 17: DNSBLIP = %q, want the /16 clamped to [83.246.7.0]", got)
	}
}
