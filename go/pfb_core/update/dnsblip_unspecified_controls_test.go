package update

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// Scenario: the IP sets drop the unspecified address only from DNSBLIP's own IPv6 list, before the Suppression CIDR Limit
// clamps it (issue #4469)
// GIVEN an IPv6 feed V whose list holds '::' beside 2001:db8::1, and a standing DNSBLIP_v6 list holding ::/8 and '::1'
// WHEN Suppression is on with an IPv6 limit of 48, so DNSBLIP's ::/8 is clamped to its bare host '::'
// THEN V's '::' and DNSBLIP's clamped '::' each still raise member_refused; DNSBLIP keeps '::1' and V keeps 2001:db8::1.
func TestTheUnspecifiedFilterLeavesOtherFeedsAndClampedRangesRefused(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	touch(t, filepath.Join(s.FeedDirs["ipv6"], "V_v6.parsed.ip"), "::\n2001:db8::1\n")
	list := filepath.Join(filepath.Dir(s.StateDir), "DNSBLIP_v6.txt")
	touch(t, list, "::/8\n::1\n")
	settings := ipSettings(nil, []any{group("V", "Deny_Both", "deny", "V")})
	settings["ingest"]["suppressionCidrV6"] = int64(48)
	out := build(t, s, IPInput{Settings: settings, DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v6", Group: "DNSBLIP", Family: "ipv6",
		Action: "Deny_Both", ListClass: "deny", Path: list}}})

	if got := body(t, s.Store, "ip-set/V/ipv6"); !slices.Equal(got, []string{"2001:db8::1"}) {
		t.Errorf("ip-set/V/ipv6 body = %q, want [2001:db8::1]", got)
	}
	if got := body(t, s.Store, "ip-set/DNSBLIP/ipv6"); !slices.Equal(got, []string{"::1"}) {
		t.Errorf("ip-set/DNSBLIP/ipv6 body = %q, want [::1]", got)
	}
	refused := map[string]bool{}
	for _, issue := range out.Issues {
		if issue.Code == "member_refused" && strings.Contains(issue.Message, `"::"`) {
			refused[issue.Resource] = true
		}
	}
	for _, id := range []string{"ip-set/V/ipv6", "ip-set/DNSBLIP/ipv6"} {
		if !refused[id] {
			t.Errorf("issues = %+v, want a member_refused naming '::' for %s", out.Issues, id)
		}
	}
}

// Scenario: an upgrade keeps the expanded spelling of '::' an earlier parser staged in a DNSBL feed's IPv6 side list
// (issue #4469, review round 1)
// GIVEN a DNSBL feed whose .parsed.v6.ip still holds '0:0:0:0:0:0:0:0' and the loopback '::1' the earlier parser staged
// WHEN the download is unchanged, so the per-feed stage reuses that side list, and the DNSBL build writes DNSBLIP
// THEN the DNSBLIP_v6.txt the build writes holds '::1' alone, and so does ip-set/DNSBLIP/ipv6, with no issue raised for it.
// The file check is defence in depth that keeps Core's intermediate list tidy: only Core's IP sets read that file (the
// set the build returns, or standingDNSBLIP on an ip Update), and the IP sets filter '::' from it themselves; the
// Outpost gets DNSBLIP only through the class-folder copies the IP sets write.
func TestAStagedExpandedUnspecifiedIPv6IsLeftOutOfDNSBLIP(t *testing.T) {
	t.Parallel()
	d := dnsblTree(t)
	srcDir := t.TempDir()
	source := filepath.Join(srcDir, "feed.txt")
	stage := &feedstage.Stage{Paths: feedstage.Paths{FeedDir: d.FeedDir},
		Fetcher: &feedfetch.Fetcher{Policy: feedfetch.Policy{LocalDirs: []string{srcDir}}}}
	feed := feedstage.Feed{ID: "dnsbl:EasyPrivacy", Kind: "dnsbl", Name: "EasyPrivacy", State: "enabled", Format: "auto",
		Source: "file://" + source}
	touch(t, source, "||[0:0:0:0:0:0:0:0]^$third-party\n||[::1]^$third-party\n||example.org^\n")
	if r := stage.Run(context.Background(), feed, feedstage.Change{Verdict: feedstage.VerdictChanged, Force: "none"}); r.Disposition == "failed" {
		t.Fatalf("the baseline run = %+v", r)
	}
	const staged = "0:0:0:0:0:0:0:0\n::1\n"
	side := filepath.Join(d.FeedDir, feed.Name+".parsed.v6.ip")
	touch(t, side, staged) // the upgrade: the side list the earlier parser staged
	if r := stage.Run(context.Background(), feed, feedstage.Change{Verdict: feedstage.VerdictUnchanged, Force: "none"}); r.Disposition != "unchanged" {
		t.Fatalf("the run = %+v, want the unchanged download reused", r)
	}
	if got, err := os.ReadFile(side); err != nil || string(got) != staged {
		t.Fatalf("the side list = %q (%v), want the earlier parse's list kept", got, err)
	}

	settings := dnsblSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed(feed.Name, "enabled", "deny"))},
		dnsblPolicy(map[string]any{"dnsblIpAction": "Deny_Both"}))
	out, err := d.Build(context.Background(), DNSBLInput{Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(filepath.Join(d.ListDir, "DNSBLIP_v6.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(written)); !slices.Equal(got, []string{"::1"}) {
		t.Errorf("DNSBLIP_v6.txt = %q, want ::1 alone: the expanded '::' left out of Core's intermediate list", written)
	}
	s := ipTree(t)
	ip := build(t, s, IPInput{Settings: ipSettings(nil, nil), DNSBLIP: out.DNSBLIP})
	if got := body(t, s.Store, "ip-set/DNSBLIP/ipv6"); !slices.Equal(got, []string{"::1"}) {
		t.Errorf("ip-set/DNSBLIP/ipv6 body = %q, want [::1]", got)
	}
	for _, issue := range slices.Concat(out.Issues, ip.Issues) {
		if issue.Resource == "ip-set/DNSBLIP/ipv6" || issue.Code == "member_refused" {
			t.Errorf("issue %+v, want none for the expanded '::' an earlier parse staged", issue)
		}
	}
}

// Scenario: the IP sets leave a continent's IPv6 list as the GeoIP stage wrote it, '::' and all (issue #4469, review
// round 3)
// GIVEN a continent (GeoIP) IPv6 list holding '::' beside the loopback '::1' and 2001:db8::1
// WHEN the IP sets build the continent's set
// THEN its '::' still raises member_refused for ip-set/Europe/ipv6, and the set keeps '::1' and 2001:db8::1: the '::'
// filter is DNSBLIP's alone.
func TestTheUnspecifiedFilterLeavesAContinentsIPv6ListRefused(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	continent := filepath.Join(s.Folders["deny"], "pfB_Europe_v6.txt")
	touch(t, continent, "::\n::1\n2001:db8::1\n")
	out := build(t, s, IPInput{Settings: ipSettings(nil, nil), GeoSets: []GeoSet{{Alias: "pfB_Europe_v6", Group: "Europe",
		Family: "ipv6", Action: "Deny_Both", ListClass: "deny", Path: continent, Changed: true}}})

	if got := body(t, s.Store, "ip-set/Europe/ipv6"); !slices.Equal(got, []string{"2001:db8::1", "::1"}) {
		t.Errorf("ip-set/Europe/ipv6 body = %q, want [2001:db8::1 ::1]", got)
	}
	refused := false
	for _, issue := range out.Issues {
		refused = refused || issue.Resource == "ip-set/Europe/ipv6" && issue.Code == "member_refused" &&
			strings.Contains(issue.Message, `"::"`)
	}
	if !refused {
		t.Errorf("issues = %+v, want a member_refused naming '::' for ip-set/Europe/ipv6", out.Issues)
	}
}
