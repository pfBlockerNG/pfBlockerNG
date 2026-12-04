package feedparse

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// shippedScripts is the package's built-in list-script folder, where the AWS region pre-scripts ship; adminScripts is the
// folder searched after it, as the package's --script-dir flags order them.
const (
	shippedScripts = "../../../src/usr/local/pkg/pfblockerng/list_scripts/builtin"
	adminScripts   = "../../../src/usr/local/pkg/pfblockerng/list_scripts"
)

// runShippedStar runs the shipped pre-script name on a copy of feed and returns the result, the staged rows and the log.
func runShippedStar(t *testing.T, name, feed, family string) (PreScriptResult, string, string) {
	t.Helper()
	work := t.TempDir()
	norm, staged := filepath.Join(work, "feed"+family+".norm"), filepath.Join(work, "feed"+family+".pre")
	if err := os.WriteFile(norm, []byte(feed), 0o644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	r := RunStarPreScript(context.Background(), filepath.Join(shippedScripts, name), []string{shippedScripts, adminScripts}, norm, staged, &log, family)
	rows := ""
	if r.OK {
		rows = readText(t, staged)
	}
	return r, rows, log.String()
}

// Each AWS region pre-script keeps exactly its region's prefixes of ip-ranges.json (the fixture has one /24 and one /48 per
// region): IPv4 from "prefixes", IPv6 from "ipv6_prefixes". US is "us-", so it takes the us-gov- regions too.
func TestAWSRegionScriptsSelectTheirRegions(t *testing.T) {
	data, err := os.ReadFile("testdata/aws-ip-ranges.json")
	if err != nil {
		t.Fatal(err)
	}
	v4 := func(n ...int) (rows string) {
		for _, i := range n {
			rows += "10." + strconv.Itoa(i) + ".0.0/24\n"
		}
		return rows
	}
	v6 := func(n ...int) (rows string) {
		for _, i := range n {
			rows += "2001:db8:" + strconv.Itoa(i) + "::/48\n"
		}
		return rows
	}
	all := make([]int, 0, 21)
	for i := 10; i <= 30; i++ {
		all = append(all, i)
	}
	for _, tc := range []struct{ script, family, want string }{
		{"ip_pre_AWS_AF.star", "_v4", v4(10)},
		{"ip_pre_AWS_ALL_REGIONS.star", "_v4", v4(all...)},
		{"ip_pre_AWS_AP.star", "_v4", v4(11, 12, 13, 14)},
		{"ip_pre_AWS_AP_EAST.star", "_v4", v4(11)},
		{"ip_pre_AWS_AP_NORTHEAST.star", "_v4", v4(12)},
		{"ip_pre_AWS_AP_SOUTH.star", "_v4", v4(13)},
		{"ip_pre_AWS_AP_SOUTHEAST.star", "_v4", v4(14)},
		{"ip_pre_AWS_CA.star", "_v4", v4(15)},
		{"ip_pre_AWS_CN.star", "_v4", v4(16, 17)},
		{"ip_pre_AWS_CN_NORTH.star", "_v4", v4(16)},
		{"ip_pre_AWS_CN_NORTHWEST.star", "_v4", v4(17)},
		{"ip_pre_AWS_EU.star", "_v4", v4(18, 19, 20, 21)},
		{"ip_pre_AWS_EU_CENTRAL.star", "_v4", v4(18)},
		{"ip_pre_AWS_EU_NORTH.star", "_v4", v4(19)},
		{"ip_pre_AWS_EU_SOUTH.star", "_v4", v4(20)},
		{"ip_pre_AWS_EU_WEST.star", "_v4", v4(21)},
		{"ip_pre_AWS_IL.star", "_v4", v4(22)},
		{"ip_pre_AWS_ME.star", "_v4", v4(23, 24)},
		{"ip_pre_AWS_ME_CENTRAL.star", "_v4", v4(23)},
		{"ip_pre_AWS_ME_SOUTH.star", "_v4", v4(24)},
		{"ip_pre_AWS_SA.star", "_v4", v4(25)},
		{"ip_pre_AWS_US.star", "_v4", v4(26, 27, 28, 29)},
		{"ip_pre_AWS_US_EAST.star", "_v4", v4(26)},
		{"ip_pre_AWS_US_GOV.star", "_v4", v4(28, 29)},
		{"ip_pre_AWS_US_WEST.star", "_v4", v4(27)},
		{"ip_pre_AWS_ALL_REGIONS.star", "_v6", v6(all...)},
		{"ip_pre_AWS_EU.star", "_v6", v6(18, 19, 20, 21)},
		{"ip_pre_AWS_US.star", "_v6", v6(26, 27, 28, 29)},
		{"ip_pre_AWS_US_GOV.star", "_v6", v6(28, 29)},
		{"ip_pre_AWS_AP_SOUTH.star", "_v6", v6(13)},
		{"ip_pre_AWS_AP_SOUTHEAST.star", "_v6", v6(14)},
	} {
		r, rows, log := runShippedStar(t, tc.script, string(data), tc.family)
		if !r.OK || rows != tc.want {
			t.Errorf("%s %s = %+v rows %q (log %q), want %q", tc.script, tc.family, r, rows, log, tc.want)
		}
	}

	// Every shipped region script is in the table above.
	shipped, _ := filepath.Glob(filepath.Join(shippedScripts, "ip_pre_AWS_*.star"))
	if len(shipped) != 25 {
		t.Fatalf("shipped AWS region scripts = %d, want 25", len(shipped))
	}
}

// IPv4 prefixes are aggregated as iprange did, and an IPv6 prefix AWS lists once per service is kept once, sorted (#1079).
func TestAWSRegionScriptsAggregateV4AndDedupV6(t *testing.T) {
	feed := `{"prefixes": [
	  {"ip_prefix": "10.0.1.0/25", "region": "eu-west-1"}, {"ip_prefix": "10.0.1.128/25", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}],
	 "ipv6_prefixes": [
	  {"ipv6_prefix": "2001:db8:14::/48", "region": "eu-west-1"}, {"ipv6_prefix": "2001:db8:13::/48", "region": "eu-west-1"},
	  {"ipv6_prefix": "2001:db8:13::/48", "region": "eu-west-1"}]}`
	if r, rows, log := runShippedStar(t, "ip_pre_AWS_EU_WEST.star", feed, "_v4"); !r.OK || rows != "10.0.1.0/24\n" {
		t.Errorf("v4 = %+v rows %q (log %q), want the halves merged into one /24", r, rows, log)
	}
	if r, rows, log := runShippedStar(t, "ip_pre_AWS_EU_WEST.star", feed, "_v6"); !r.OK ||
		rows != "2001:db8:13::/48\n2001:db8:14::/48\n" {
		t.Errorf("v6 = %+v rows %q (log %q), want each prefix once, sorted", r, rows, log)
	}
}

// A download that is not ip-ranges.json, or has no prefix for the region, fails the stage: the list keeps its last feed.
func TestAWSRegionScriptsFailOnBadOrUnmatchedFeeds(t *testing.T) {
	for name, feed := range map[string]string{
		"malformed": "not-json{",
		"unmatched": `{"prefixes": [{"ip_prefix": "10.0.0.0/24", "region": "us-east-1"}], "ipv6_prefixes": []}`,
	} {
		r, _, log := runShippedStar(t, "ip_pre_AWS_AF.star", feed, "_v4")
		if r.OK || r.Reason != PreScriptExit {
			t.Errorf("%s feed = %+v (log %q), want the stage failed", name, r, log)
		}
		if name == "unmatched" && !strings.Contains(log, "no prefixes matched") {
			t.Errorf("unmatched feed log %q does not say no prefixes matched", log)
		}
	}
}

// Region rows whose prefixes all fail to parse leave nothing after aggregation: as the shell script's empty-output check
// did, that fails the stage instead of publishing an empty list.
func TestAWSRegionScriptsFailWhenNoPrefixSurvivesAggregation(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "not-a-prefix", "region": "af-south-1"}], "ipv6_prefixes": []}`
	if r, rows, log := runShippedStar(t, "ip_pre_AWS_AF.star", feed, "_v4"); r.OK || r.Reason != PreScriptExit ||
		!strings.Contains(log, "no prefixes matched") {
		t.Fatalf("unparseable prefixes = %+v rows %q (log %q), want the stage failed", r, rows, log)
	}
}

// A built-in's load() resolves in the built-in folder first: an admin's same-named aws_region_prefixes.star never replaces it.
func TestABuiltinLoadWinsOverAnAdminScriptOfTheSameName(t *testing.T) {
	admin := t.TempDir()
	if err := os.WriteFile(filepath.Join(admin, "aws_region_prefixes.star"), []byte("fail(\"the admin copy was loaded\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	norm, staged := filepath.Join(work, "feed_v4.norm"), filepath.Join(work, "feed_v4.pre")
	feed := `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}], "ipv6_prefixes": []}`
	if err := os.WriteFile(norm, []byte(feed), 0o644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	r := RunStarPreScript(context.Background(), filepath.Join(shippedScripts, "ip_pre_AWS_EU.star"), []string{shippedScripts, admin}, norm, staged, &log, "_v4")
	if !r.OK || readText(t, staged) != "10.0.1.0/24\n" {
		t.Fatalf("built-in EU script with an admin aws_region_prefixes.star = %+v (log %q)", r, log.String())
	}
}
