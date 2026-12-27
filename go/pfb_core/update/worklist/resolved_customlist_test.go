package worklist

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// What a Custom List keeps of private and reserved addresses with Suppression on (issue #5332): one with Enable Domain/AS in a Deny
// group holds what its domains and AS numbers resolve to, so it is filtered as a feed is.

const (
	reservedV4 = "192.168.1.1\n10.0.0.9\n100.64.0.1\n127.0.0.1\n169.254.1.1\n192.0.2.7\n224.0.0.5\n"
	reservedV6 = "fd00::1\nfe80::1\n2001:db8::1\nff02::1\n"
)

// resolver is a stage of kind whose domains resolve to answers, and whose AS64500 has the ranges of asn, as asn.mmdb has them.
func resolver(t *testing.T, kind, answers, asn string) *feedstage.Stage {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "asn.mmdb")
	geoiptest.WriteASN(t, db, asn)
	stage := &feedstage.Stage{Paths: feedstage.Paths{FeedDir: t.TempDir()}, Config: feedstage.Config{Suppression: true}}
	stage.Fetcher = &feedfetch.Fetcher{ASNDB: db, Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range strings.Fields(answers) {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}}
	return stage
}

// runCustom runs the Custom List text of a group of kind as an Update does, and returns the result and the parsed list.
func runCustom(t *testing.T, stage *feedstage.Stage, kind, class, text string, resolved bool) (feedstage.Result, []string) {
	t.Helper()
	empty := map[string]any{"groups": []any{}}
	in := Input{Trigger: "manual", Scope: "ip", Force: "none", Stages: map[string]*feedstage.Stage{kind: stage},
		Settings: map[string]map[string]any{"feeds/ipv4": empty, "feeds/ipv6": empty, "feeds/dnsbl": empty}}
	in.Settings["feeds/"+kind] = map[string]any{"groups": []any{map[string]any{"name": "G", "action": "Deny_Both", "listClass": class,
		"updateFrequency": "01hour", "customList": text, "whoisConvert": resolved, "suppressionCidr": int64(0), "feeds": []any{}}}}
	item := onlyItem(t, build(t, in))
	result := stage.Run(context.Background(), item.Feed, item.Change)
	list, err := os.ReadFile(filepath.Join(stage.Paths.FeedDir, item.Feed.Name+".parsed.ip"))
	if err != nil {
		t.Fatal(err)
	}
	return result, strings.Fields(string(list))
}

// Scenario Outline: which Custom Lists lose private and reserved addresses
// GIVEN a Custom List that holds, or whose domain resolves to, a public address and private and reserved ones
// WHEN an Update runs it
// THEN one with Enable Domain/AS of a Deny list keeps the public address alone, and any other keeps them all.
func TestAResolvedDenyCustomListKeepsNoReservedAddress(t *testing.T) {
	for _, kind := range []string{"ipv4", "ipv6"} {
		public, reserved := "9.9.9.9\n", reservedV4
		if kind == "ipv6" {
			public, reserved = "2620:fe::fe\n", reservedV6
		}
		all := strings.Fields(public + reserved)
		for _, tc := range []struct {
			name, class           string
			resolved, suppression bool
			want                  []string
		}{
			{"resolved, deny", "deny", true, true, strings.Fields(public)},
			{"resolved, deny, Suppression off", "deny", true, false, all},
			{"resolved, permit", "permit", true, true, all},
			{"resolved, match", "match", true, true, all},
			{"resolved, native: an inverted Deny list too", "native", true, true, all},
			{"typed, deny", "deny", false, true, all},
		} {
			t.Run(kind+", "+tc.name, func(t *testing.T) {
				stage := resolver(t, kind, public+reserved, "")
				stage.Config.Suppression = tc.suppression
				text := public + reserved
				if tc.resolved {
					text = "host.example\n"
				}
				result, got := runCustom(t, stage, kind, tc.class, text, tc.resolved)
				if !slices.Equal(got, tc.want) || result.Disposition != "changed" || result.ParseFailures != 0 {
					t.Errorf("expected %q without a parse failure, actual %q, %+v", tc.want, got, result)
				}
			})
		}
	}
}

// WHEN an AS of a Deny list has reserved ranges beside public ones, and a Suppression CIDR Limit is set THEN the reserved ones are left
// out without a parse failure, and the public ones keep their width, as in any Custom List.
func TestAResolvedDenyCustomListKeepsPublicRangesWhole(t *testing.T) {
	for _, tc := range []struct {
		kind, asn, want string
	}{
		{"ipv4", "100.64.0.0,100.127.255.255,AS64500,Example,example.org\n12.0.0.0,12.255.255.255,AS64500,Example,example.org\n", "12.0.0.0/8"},
		{"ipv6", "fd00::,fd00:0:0:ffff:ffff:ffff:ffff:ffff,AS64500,Example,example.org\n2620:fe::,2620:fe:0:ffff:ffff:ffff:ffff:ffff,AS64500,Example,example.org\n",
			"2620:fe::/48"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			stage := resolver(t, tc.kind, "", tc.asn)
			stage.Config.FloorV4, stage.Config.FloorV6 = 16, 64
			result, got := runCustom(t, stage, tc.kind, "deny", "AS64500\n", true)
			if !slices.Equal(got, []string{tc.want}) || result.ParseFailures != 0 {
				t.Errorf("expected %q without a parse failure, actual %q, %+v", tc.want, got, result)
			}
		})
	}
}

// Scenario: a resolved Deny list left without an address is published empty, so what an earlier Update added does not stay
// GIVEN a list that resolved to a public address
// WHEN its domain, or its AS, resolves to private addresses alone
// THEN the list is empty, and the Update reports no failure.
func TestAResolvedDenyCustomListLeftEmptyIsPublishedEmpty(t *testing.T) {
	const private = "10.0.0.0,10.255.255.255,AS64500,Example,example.org\nfd00::,fd00::ffff,AS64500,Example,example.org\n"
	for kind, addrs := range map[string][2]string{"ipv4": {"9.9.9.9", reservedV4}, "ipv6": {"2620:fe::fe", reservedV6}} {
		for _, entry := range []string{"host.example\n", "AS64500\n"} {
			t.Run(kind+", "+strings.TrimSpace(entry), func(t *testing.T) {
				stage := resolver(t, kind, addrs[0], private)
				if _, got := runCustom(t, stage, kind, "deny", "host.example\n", true); !slices.Equal(got, []string{addrs[0]}) {
					t.Fatalf("before: expected %q, actual %q", addrs[0], got)
				}
				stage.Fetcher.Lookup = resolver(t, kind, addrs[1], "").Fetcher.Lookup
				result, got := runCustom(t, stage, kind, "deny", entry, true)
				if len(got) != 0 || result.Disposition != "changed" || result.ParseFailures != 0 {
					t.Errorf("expected an empty list without a failure, actual %q, %+v", got, result)
				}
			})
		}
	}
}

// WHEN a list that kept its private address becomes one that is filtered, and its domain resolves as before THEN the next Update
// filters it: the setting is part of what the stored list stands for, as it is for a list stored by a Core without the filter.
func TestAStoredResolvedListIsFilteredWithoutANewAnswer(t *testing.T) {
	stage := resolver(t, "ipv4", "9.9.9.9 192.168.1.1", "")
	if _, got := runCustom(t, stage, "ipv4", "permit", "host.example\n", true); !slices.Equal(got, []string{"9.9.9.9", "192.168.1.1"}) {
		t.Fatalf("before: %q", got)
	}
	if _, got := runCustom(t, stage, "ipv4", "deny", "host.example\n", true); !slices.Equal(got, []string{"9.9.9.9"}) {
		t.Errorf("expected the private address left out, actual %q", got)
	}
}

// WHEN the domain of a resolved IPv4 list answers 0.0.0.0 alone, as a DNS blocklist does for a name it blocks THEN the last list stays, as
// it does in any Custom List: Suppression did not empty it.
func TestAResolvedDenyCustomListKeepsItsLastListWhenItsDomainIsBlocked(t *testing.T) {
	stage := resolver(t, "ipv4", "9.9.9.9", "")
	runCustom(t, stage, "ipv4", "deny", "host.example\n", true)
	stage.Fetcher.Lookup = resolver(t, "ipv4", "0.0.0.0", "").Fetcher.Lookup
	if result, got := runCustom(t, stage, "ipv4", "deny", "host.example\n", true); !slices.Equal(got, []string{"9.9.9.9"}) || result.Disposition != "empty" {
		t.Errorf("expected the last list, actual %q, %+v", got, result)
	}
}
