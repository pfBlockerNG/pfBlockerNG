package feedparse_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

func TestDenyAllowConditionalRules(t *testing.T) {
	tests := []struct {
		name, mode, provenance string
		rules                  []string
		blocked, passed        string
		top1m                  bool
	}{
		{
			name:    "last exclusion option wins",
			rules:   []string{"||example.org^$denyallow=a.example.org,denyallow=b.example.org"},
			blocked: "example.org a.example.org",
			passed:  "b.example.org",
		},
		{
			name:    "empty companion tokens",
			rules:   []string{"||example.org^$denyallow=skip.example.org,"},
			blocked: "example.org",
			passed:  "skip.example.org",
		},
		{
			name: "disjoint exclusion keeps exact custom Permit",
			mode: "permit", provenance: "user",
			rules:   []string{"|example.org^$denyallow=unrelated.net"},
			blocked: "www.example.org",
			passed:  "example.org",
		},

		{
			name:    "start-only anchor",
			rules:   []string{"|example.org$denyallow=skip.example.org"},
			blocked: "example.org example.org.other.net",
			passed:  "notexample.org child.example.org",
		},
		{
			name:    "unanchored wildcard",
			rules:   []string{"ads*.example.org$denyallow=skip.ads.example.org"},
			blocked: "ads01.example.org prefixads01.example.org",
			passed:  "skip.ads.example.org unrelated.org",
		},

		{
			name:    "anchored match all",
			rules:   []string{"||*^$denyallow=com|net", "@@||*^$denyallow=keep.example.org"},
			blocked: "keep.example.org",
			passed:  "example.org skip.example.com skip.example.net",
		},
		{
			name:    "start-only wildcard",
			rules:   []string{"|ads*.example.org$denyallow=skip.ads.example.org"},
			blocked: "ads01.example.org",
			passed:  "prefixads01.example.org skip.ads.example.org",
		},

		{
			name:    "pipe only match all",
			rules:   []string{"|$denyallow=com|net"},
			blocked: "outside.org",
			passed:  "example.com example.net",
		},
		{
			name:    "caret wildcard has no www alias",
			rules:   []string{"|ads*.example.org^$denyallow=skip.example.org"},
			blocked: "ads01.example.org",
			passed:  "www.ads01.example.org",
		},
		{
			name:    "paired wildcard block has no www alias",
			rules:   []string{"|ads*.example.org^|$denyallow=skip.example.org"},
			blocked: "ads01.example.org",
			passed:  "www.ads01.example.org",
		},
		{
			name:    "single pipe subtree keeps TOP1M",
			top1m:   true,
			rules:   []string{"|*.example.org^$denyallow=skip.example.org"},
			blocked: "x.example.org",
			passed:  "example.org popular.example.org skip.example.org",
		},

		{
			name:    "single pipe leading wildcard excludes apex",
			rules:   []string{"||example.org^", "@@|*.example.org^$denyallow=skip.example.org"},
			blocked: "example.org skip.example.org",
			passed:  "child.example.org",
		},
		{
			name:    "wildcard with an IDNA separator",
			rules:   []string{"||ads*。example.org^$denyallow=skip.example.org"},
			blocked: "ads01.example.org",
			passed:  "skip.example.org",
		},

		{
			name:    "bare anchor is a reference substring",
			rules:   []string{"example.org$denyallow=skip.example.org"},
			blocked: "example.org notexample.org example.org.other.net",
			passed:  "skip.example.org",
		},
		{
			name:    "bare end anchor is a reference suffix",
			rules:   []string{"ample.org^|$denyallow=skip.ample.org"},
			blocked: "example.org ample.org",
			passed:  "skip.ample.org ample.org.other.net",
		},
		{
			name:    "modifier-only block and exception",
			rules:   []string{"$denyallow=skip.example.org", "@@$denyallow=keep.example.org"},
			blocked: "keep.example.org",
			passed:  "other.org skip.example.org",
		},
		{
			name:    "short conditional allows",
			rules:   []string{"||example.org^", "||example.net^", "@@|example.org^$denyallow=unrelated.org", "@@example.net^|$denyallow=skip.example.net"},
			blocked: "www.example.org child.example.org skip.example.net",
			passed:  "example.org example.net other.example.net",
		},
		{
			name:    "paired exact exception keeps existing www coverage",
			rules:   []string{"||example.org^", "@@|example.org^|$denyallow=unrelated.net"},
			blocked: "child.example.org",
			passed:  "example.org www.example.org",
		},

		{
			name:    "descendant-only exception",
			rules:   []string{"||example.org^", "@@.example.org^$denyallow=skip.example.org"},
			blocked: "example.org skip.example.org",
			passed:  "www.example.org child.example.org",
		},
		{
			name:    "regex exception includes optional www",
			rules:   []string{"||example.org^", `@@/^(www\.)?example\.org$/$denyallow=skip.example.org`},
			blocked: "skip.example.org child.example.org",
			passed:  "example.org www.example.org",
		},
		{
			name:    "exclusion leaves a separate block",
			rules:   []string{"||example.org^$denyallow=skip.example.org", "||force.skip.example.org^"},
			blocked: "example.org x.example.org force.skip.example.org notskip.example.org",
			passed:  "skip.example.org x.skip.example.org",
		},
		{
			name:    "same anchor keeps each condition",
			rules:   []string{"||example.org^$denyallow=a.example.org|c.example.org,important", "||example.org^$denyallow=b.example.org|c.example.org"},
			blocked: "a.example.org b.example.org",
			passed:  "c.example.org",
		},
		{
			name:    "exception applies outside the excluded subtree",
			rules:   []string{"||example.org^", "@@||example.org^$denyallow=keep.example.org"},
			blocked: "keep.example.org child.keep.example.org",
			passed:  "example.org x.example.org",
		},
		{
			name:    "wildcard ICANN suffix",
			rules:   []string{"*$denyallow=example.*"},
			blocked: "notexample.com example.sub.com other.org example.invalid",
			passed:  "example.com below.example.co.uk",
		},
		{
			name:    "wildcard hostname",
			rules:   []string{"||ad*.example.org^$denyallow=ads.example.org"},
			blocked: "advert.example.org",
			passed:  "ads.example.org sub.ads.example.org",
		},
		{
			name:    "subdomains only",
			rules:   []string{".example.org^$denyallow=skip.example.org"},
			blocked: "x.example.org",
			passed:  "example.org skip.example.org",
		},
		{
			name:    "regex",
			rules:   []string{`/(^|\.)ad[sx]\.example\.org$/$denyallow=ads.example.org`},
			blocked: "adx.example.org",
			passed:  "ads.example.org",
		},
		{
			name: "custom permit",
			mode: "permit", provenance: "user",
			rules:   []string{"||example.org^$denyallow=skip.example.org"},
			blocked: "skip.example.org",
			passed:  "example.org x.example.org",
		},
		{
			name:    "filtered group keeps TOP1M",
			top1m:   true,
			rules:   []string{"||example.org^$denyallow=skip.example.org,important"},
			blocked: "example.org x.example.org",
			passed:  "popular.example.org skip.example.org",
		},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := feedparse.DNSBLConfig{ABPFeed: true, Custom: tc.provenance == "user", ParseMode: feedparse.ParseStrict, ICANN: feedparse.AnyTLD}
			feed := dnsbl.Feed{Name: fmt.Sprintf("Rules_%d", i), Group: "DNSBL_Rules", LogFlag: "1", Mode: tc.mode, Provenance: tc.provenance, Top1m: tc.top1m}
			for _, rule := range tc.rules {
				rows := rowsOf(rule, cfg)
				if len(rows) != 1 {
					t.Errorf("staged %d rows for %q, want one", len(rows), rule)
				}
				feed.Rows = append(feed.Rows, rows...)
			}
			feeds := []dnsbl.Feed{feed}
			if tc.mode == "permit" {
				feeds = append(feeds, dnsbl.Feed{Name: "Deny", Group: "DNSBL_Deny", LogFlag: "1", Mode: "deny", Rows: []string{"||example.org^"}})
			}
			wantBlocked := strings.Fields(tc.blocked)
			names := append(wantBlocked, strings.Fields(tc.passed)...)
			for i := range names {
				names[i] += "."
			}
			set := dnsbl.Set{Feeds: feeds, Top1mEnabled: tc.top1m, Top1m: []string{"popular.example.org"}}
			for i, got := range blocksInSet(t, set, names...) {
				if want := i < len(wantBlocked); got != want {
					t.Errorf("%s blocked = %t, want %t", names[i], got, want)
				}
			}
		})
	}
}

func TestDenyAllowAnchorVariants(t *testing.T) {
	for _, tc := range []struct {
		rule                        string
		permit, passApex, passChild bool
	}{
		{rule: "|example.org^$denyallow=skip.example.org", passChild: true},
		{rule: "|example.org|$denyallow=skip.example.org", passChild: true},
		{rule: "|example.org^|$denyallow=skip.example.org", passChild: true},
		{rule: "example.org^|$denyallow=skip.example.org"},
		{rule: ".example.org^|$denyallow=skip.example.org", passApex: true},
		{rule: "example.org^$denyallow=skip.example.org"},
		{rule: ".example.org^$denyallow=skip.example.org", permit: true, passChild: true},
		{rule: ".example.org^$denyallow=unrelated.net", permit: true, passChild: true},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			cfg := feedparse.DNSBLConfig{ABPFeed: true, Custom: tc.permit, ParseMode: feedparse.ParseStrict, ICANN: feedparse.AnyTLD}
			rows := rowsOf(tc.rule, cfg)
			if len(rows) != 1 {
				t.Fatalf("staged %d rows, want one", len(rows))
			}
			feeds := []dnsbl.Feed{{Name: "Rules", Group: "DNSBL_Rules", LogFlag: "1", Mode: "deny", Rows: rows}}
			if tc.permit {
				feeds[0].Mode, feeds[0].Provenance = "permit", "user"
				feeds = append(feeds, dnsbl.Feed{Name: "Deny", Group: "DNSBL_Deny", LogFlag: "1", Rows: []string{"||example.org^"}})
			}
			names := []string{"example.org.", "child.example.org."}
			want := []bool{!tc.passApex, !tc.passChild}
			for i, got := range blocks(t, feeds, names...) {
				if got != want[i] {
					t.Errorf("%s blocked = %t, want %t", names[i], got, want[i])
				}
			}
		})
	}
}
