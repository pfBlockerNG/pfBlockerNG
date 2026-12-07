package feedstage

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
)

// Scenario (issue #4473): a row's AS loses its prefixes of the family while every other entry of the row fails.
// Given an IPv6 whois feed whose AS had an IPv6 range, beside a domain that never resolves or an AS asn.csv never lists,
// so its list holds that range, when asn.csv later lists only IPv4 rows for the AS and the feed runs again, then nothing
// of the row resolved: the run fails as whois_failed, the last list stays, and the failure marker is left.
func TestARowWhoseOnlyResolvedASHasNoPrefixFailsAndKeepsItsList(t *testing.T) {
	for _, tc := range []struct {
		name, source string
	}{
		{"beside a domain that does not resolve", "AS64500,bad.invalid"},
		{"beside an AS asn.csv does not list", "AS64500,AS64599"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage := testStage(t)
			stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				return nil, errors.New("lookup failed")
			}
			csv := filepath.Join(t.TempDir(), "asn.csv")
			writeFile(t, csv, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
			stage.Fetcher.ASNCSV = csv
			feed := testFeed("ipv6", "enabled", "whois", tc.source)
			list := filepath.Join(stage.Paths.FeedDir, "feed_v6.parsed.ip")
			if got := run(stage, feed, "none"); got.Reason != "whois_partial" || got.Entries != 1 {
				t.Fatalf("the run while the AS holds an IPv6 range = %+v, want whois_partial with its one entry", got)
			}
			before := readFile(t, list)
			if before == "" {
				t.Fatal("the list is empty while the AS holds an IPv6 range")
			}
			writeFile(t, csv, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
			got := run(stage, feed, "none")
			if got.Disposition != "failed" || got.Stage != "whois" || got.Reason != "whois_failed" {
				t.Fatalf("the run = %+v, want failed/whois/whois_failed", got)
			}
			if after := readFile(t, list); after != before {
				t.Errorf("the list = %q, want the last list %q kept", after, before)
			}
			if !regularExists(filepath.Join(stage.Paths.FeedDir, "feed_v6.fail")) {
				t.Error("the failure marker is missing, want it left")
			}
		})
	}
}

// Scenario (issue #4473): the same row as a custom Domain/AS list.
// Given a custom IPv4 list of an AS and a domain that never resolves, whose list holds the AS's range, when asn.csv later
// lists only an IPv6 row for the AS, then the run fails as whois_failed and the last list stays.
func TestACustomRowWhoseOnlyResolvedASHasNoPrefixFailsAndKeepsItsList(t *testing.T) {
	stage, feed, _ := localStage(t)
	stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("lookup failed")
	}
	stage.Fetcher.ASNCSV = filepath.Join(t.TempDir(), "asn.csv")
	writeFile(t, stage.Fetcher.ASNCSV, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\nbad.invalid\n", ""
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Reason != "whois_partial" {
		t.Fatalf("the run while the AS holds an IPv4 range = %+v, want whois_partial", got)
	}
	if before := readFile(t, list); before != "198.51.100.0/24\n" {
		t.Fatalf("the list = %q, want the AS's range", before)
	}
	writeFile(t, stage.Fetcher.ASNCSV, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "failed" || got.Stage != "whois" || got.Reason != "whois_failed" {
		t.Fatalf("the run = %+v, want failed/whois/whois_failed", got)
	}
	if after := readFile(t, list); after != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the last list kept", after)
	}
}
