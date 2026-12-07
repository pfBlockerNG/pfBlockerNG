package update

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// legacyUnspecifiedV6 is a feed's .parsed.v6.ip as the parser before #4469 staged it from an EasyPrivacy-style feed: the
// unspecified address '::' of a ||[::]^ rule beside the loopback '::1' of a ||[::1]^ rule.
const legacyUnspecifiedV6 = "::\n::1\n"

// Scenario: an upgrade keeps the '::' an earlier parser staged in a DNSBL feed's IPv6 side list (issue #4469, blind review)
// GIVEN a DNSBL feed whose .parsed.v6.ip still holds the '::' and '::1' the earlier parser staged
// WHEN the download is unchanged, so the per-feed stage reuses that side list, and the DNSBL build hands DNSBLIP to the IP
// sets
// THEN ip-set/DNSBLIP/ipv6 holds the loopback '::1' alone, and no issue is raised for it: the '::' is no member_refused.
func TestStagedUnspecifiedIPv6FromAnEarlierParseRaisesNoMemberRefused(t *testing.T) {
	t.Parallel()
	d := dnsblTree(t)
	srcDir := t.TempDir()
	source := filepath.Join(srcDir, "feed.txt")
	stage := &feedstage.Stage{Paths: feedstage.Paths{FeedDir: d.FeedDir},
		Fetcher: &feedfetch.Fetcher{Policy: feedfetch.Policy{LocalDirs: []string{srcDir}}}}
	feed := feedstage.Feed{ID: "dnsbl:EasyPrivacy", Kind: "dnsbl", Name: "EasyPrivacy", State: "enabled", Format: "auto",
		Source: "file://" + source}
	text := "||[::]^$third-party\n||[::1]^$third-party\n||example.org^\n"

	touch(t, source, text)
	if r := stage.Run(context.Background(), feed, feedstage.Change{Verdict: feedstage.VerdictChanged, Force: "none"}); r.Disposition == "failed" {
		t.Fatalf("the baseline run = %+v", r)
	}
	side := filepath.Join(d.FeedDir, feed.Name+".parsed.v6.ip")
	touch(t, side, legacyUnspecifiedV6) // the upgrade: the side list the earlier parser staged

	r := stage.Run(context.Background(), feed, feedstage.Change{Verdict: feedstage.VerdictUnchanged, Force: "none"})
	if r.Disposition != "unchanged" || r.Reason != "normalized_unchanged" {
		t.Fatalf("the run = %+v, want the unchanged download reused", r)
	}
	if got, err := os.ReadFile(side); err != nil || string(got) != legacyUnspecifiedV6 {
		t.Fatalf("the side list = %q (%v), want the earlier parse's list kept", got, err)
	}

	settings := dnsblSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed(feed.Name, "enabled", "deny"))},
		dnsblPolicy(map[string]any{"dnsblIpAction": "Deny_Both"}))
	out, err := d.Build(context.Background(), DNSBLInput{Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	s := ipTree(t)
	ip := build(t, s, IPInput{Settings: ipSettings(nil, nil), DNSBLIP: out.DNSBLIP})
	if got := body(t, s.Store, "ip-set/DNSBLIP/ipv6"); !slices.Equal(got, []string{"::1"}) {
		t.Errorf("ip-set/DNSBLIP/ipv6 body = %q, want [::1]: the loopback kept, the unspecified address dropped", got)
	}
	for _, issue := range slices.Concat(out.Issues, ip.Issues) {
		if issue.Resource == "ip-set/DNSBLIP/ipv6" || issue.Code == "member_refused" {
			t.Errorf("issue %+v, want none for the '::' an earlier parse staged", issue)
		}
	}
}
