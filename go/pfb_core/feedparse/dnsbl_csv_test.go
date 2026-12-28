package feedparse

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// GIVEN a download in a CSV format that has a pre-script in the feeds bundle THEN CSVScript names that script, and the package has it.
// Anything else, such as a list that only mentions one of them, has none.
func TestCSVScript(t *testing.T) {
	const (
		phish = "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n1,http://a.example/x,http://d.example/1,t,yes,t,yes,Other\n"
		dga   = "a.example.com,Domain used by X,2026-12-25,http://osint.bambenekconsulting.com/manual/cl.txt\n"
		otx   = "Indicator type,Indicator,Description\ndomain,a.example.com,x\n"
		et    = "domain, category, score\na.example.com,1,99\n"
	)
	bundle, err := os.ReadFile("../../../src/usr/local/pkg/pfblockerng/core/share/feeds.bundle")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ text, want string }{
		"PhishTank":                         {phish, "dnsbl_pre_pfB_PhishTank.star"},
		"Bambenek":                          {dga, "dnsbl_pre_pfB_Bambenek.star"},
		"Bambenek with commas in its text":  {"a.example.com,\"used by X, Y\",2026-12-25,http://osint.bambenekconsulting.com/x\n", "dnsbl_pre_pfB_Bambenek.star"},
		"Bambenek with an address first":    {"https://" + dga, "dnsbl_pre_pfB_Bambenek.star"},
		"Bambenek with a # in its text":     {"a.example.com,Domain #1 used by X,2026-12-25,http://osint.bambenekconsulting.com/x\n", "dnsbl_pre_pfB_Bambenek.star"},
		"Bambenek below its banner":         {strings.Repeat("## a banner, with, commas\n", 5000) + "\n" + dga, "dnsbl_pre_pfB_Bambenek.star"},
		"OTX":                               {otx, "dnsbl_pre_pfB_AlienVault_OTX.star"},
		"Bambenek below a long line":        {"# " + strings.Repeat("x", 100000) + "\n" + dga, "dnsbl_pre_pfB_Bambenek.star"},
		"Bambenek below a line too long":    {"# " + strings.Repeat("x", maxFeedLineBytes) + "\n" + dga, "dnsbl_pre_pfB_Bambenek.star"},
		"ET IQRisk":                         {et, "dnsbl_pre_pfB_ET_IQRisk.star"},
		"a format without a script":         {"timestamp,type,domain,ip\n1,x,a.example.com,198.51.100.7\n", ""},
		"a list of domains":                 {"a.example.com\n" + dga, ""},
		"a list from Bambenek":              {"# from osint.bambenekconsulting.com, a, b, c\na.example.com # see osint.bambenekconsulting.com, one, two\n", ""},
		"an address with one of Bambenek":   {"https://ads.example.com/x?next=a,http://osint.bambenekconsulting.com/info\n", ""},
		"a comment with one of Bambenek":    {"0.0.0.0 ads.example.com # Source,http://osint.bambenekconsulting.com/manual/\n", ""},
		"a comment that looks like a table": {"# phish_id,url,phish_detail_url\na.example.com\n", ""},
		"nothing":                           {"", ""},
	} {
		path := filepath.Join(t.TempDir(), "feed")
		if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := CSVScript(path); got != tc.want {
			t.Errorf("%s: script %q, want %q", name, got, tc.want)
		}
		if !strings.Contains(string(bundle), tc.want) {
			t.Errorf("%s: the package has no %s", name, tc.want)
		}
	}
	if got := CSVScript(filepath.Join(t.TempDir(), "gone")); got != "" {
		t.Errorf("no file: script %q, want none", got)
	}
}

// Columns between commas are no list: which of them holds the domain is not Core's to guess, so the row fails wherever it stands in the
// feed (issues #5652, #6138). Only an address that a web scheme opens may hold commas itself.
func TestARowOfColumnsFailsWhereverItStands(t *testing.T) {
	for name, tc := range map[string]struct {
		row  string
		want []DNSBLRow
	}{
		"an address in the second column":       {"1,http://ads.example.net/x,2026-12-01", nil},
		"a name after a blank":                  {"Seen shop.example.com today,http://ads.example.net/x,2026-12-01", nil},
		"a name in the first column":            {"evil.example.com,Malware,99", nil},
		"a row of PhishTank":                    {"1,https://docs.example.com/x,http://www.phishtank.com/1,2026-12-27,yes,2026-12-27,yes,Other", nil},
		"an address with commas":                {"http://evil.example.com/a,b,c", []DNSBLRow{{Text: "evil.example.com"}}},
		"a # in an address in a column":         {"1,http://login.example.net/page #top,http://www.phishtank.com/1,2026-12-27,yes,2026-12-27,yes,Other", nil},
		"an address in the first of columns":    {"http://evil.example.com/x,Seen shop.example.com today,2026-12-01", nil},
		"an address with commas and a comment":  {"http://evil.example.com/a,b,c # one, two", []DNSBLRow{{Text: "evil.example.com"}}},
		"a hosts line with commas in a comment": {"0.0.0.0 ads.example.com # a, b, c", []DNSBLRow{{Text: "ads.example.com"}}},
		"an Adblock rule with commas":           {"||ads.example.com^$denyallow=a.example|b.example,important,all", []DNSBLRow{{ABP: true, Text: "||ads.example.com^$denyallow=a.example|b.example,important,all"}}},
	} {
		for place, before := range map[string]string{"first": "", "below a plain row": "plain.example.com"} {
			p := NewDNSBLParser(DNSBLConfig{ParseMode: ParseLenient})
			if before != "" {
				p.Line(before + "\n")
			}
			got := p.Line(tc.row + "\n")
			if !reflect.DeepEqual(got.Rows, tc.want) || (len(got.Fail) == 1) != (tc.want == nil) || got.Unread != (tc.want == nil) {
				t.Errorf("%s, %s: %+v, want the rows %+v", name, place, got, tc.want)
			}
		}
	}
}
