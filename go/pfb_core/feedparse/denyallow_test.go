package feedparse_test

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

func TestDenyAllowOutsideDomainAnchor(t *testing.T) {
	for _, provenance := range []string{"feed", "user"} {
		t.Run(provenance, func(t *testing.T) {
			cfg := feedparse.DNSBLConfig{ABPFeed: true, Custom: provenance == "user", ParseMode: feedparse.ParseStrict}
			line := "||example.org^$denyallow=OtherExample.org|other.net"
			rows := rowsOf(line, cfg)
			if len(rows) != 1 || decider.IgnoredRule(rows[0]) {
				t.Errorf("valid rule ignored: %q", line)
			}
			feed := dnsbl.Feed{Name: "Mine", Group: "DNSBL_Mine", LogFlag: "1", Provenance: provenance, Mode: "deny", Rows: rows}
			names := []string{"example.org.", "a.example.org.", "otherexample.org.", "other.net."}
			for i, got := range blocks(t, []dnsbl.Feed{feed}, names...) {
				if want := i < 2; got != want {
					t.Errorf("%s blocked = %t, want %t", names[i], got, want)
				}
			}
		})
	}
}

func TestDenyAllowBadfilterKeepsUnmodifiedRule(t *testing.T) {
	feed := dnsbl.Feed{
		Name: "Mine", Group: "DNSBL_Mine", LogFlag: "1", Provenance: "feed", Mode: "deny",
		Rows: []string{
			"||example.org^",
			"||example.org^$denyallow=other.net,badfilter",
			"||example.net^$denyallow=other.org|third.com",
			"||example.net^$denyallow=third.com|other.org,badfilter",
		},
	}
	names := []string{"example.org.", "example.net."}
	for i, got := range blocks(t, []dnsbl.Feed{feed}, names...) {
		if want := i == 0; got != want {
			t.Errorf("%s blocked = %t, want %t", names[i], got, want)
		}
	}
}

func TestDenyAllowMalformedExclusionsStayInactive(t *testing.T) {
	for _, option := range []string{"=", "=other.net|", "=.other.net", "=other.net|~third.net", "=other.net|not a hostname", "=other_name.net", "=skip.xn--x", " =other.net"} {
		line := "||example.org^$denyallow" + option
		if !decider.IgnoredRule(line) {
			t.Errorf("malformed exclusion was ignored by the parser but activated the rule: %q", line)
		}
	}
}

func TestDenyAllowOptionDoesNotAcceptPaddedTokens(t *testing.T) {
	for _, line := range []string{
		"*$important, denyallow=skip.example.org",
		"||example.org^$denyallow=skip.example.org ,important",
	} {
		if !decider.IgnoredRule(line) {
			t.Errorf("the malformed modifier allows the rule to activate: %q", line)
		}
	}
}

func TestDenyAllowCommentDoesNotSelectAdblock(t *testing.T) {
	abp, err := feedparse.DNSBLFeedIsABP(strings.NewReader("! Example rule example.org^$denyallow=skip.example.org\nrouter.lan\n"), feedparse.DNSBLConfig{})
	if err != nil || abp {
		t.Fatalf("plain feed became Adblock: %t, %v", abp, err)
	}
	cfg := feedparse.DNSBLConfig{ABPFeed: true, ICANN: feedparse.AnyTLD}
	rows := rowsOf("example.org^$important # denyallow=skip.example.org", cfg)
	if len(rows) != 1 || rows[0] != "||example.org^$important" {
		t.Errorf("staged %q, want the original important rule", rows)
	}
}

func TestDenyAllowMalformedCompanionIsIgnored(t *testing.T) {
	if row := "||example.org^$important ,denyallow=skip.example.org"; !decider.IgnoredRule(row) {
		t.Errorf("malformed rule was accepted: %s", row)
	}
}

func TestDenyAllowBareUnicodeIsStagedAsASCII(t *testing.T) {
	for _, host := range []string{"bücher.org", "bu\u0308cher.org", "bücher。org"} {
		rows := rowsOf(host+"^$denyallow=skip.xn--bcher-kva.org", feedparse.DNSBLConfig{ABPFeed: true})
		if len(rows) != 1 || rows[0] != "xn--bcher-kva.org^$denyallow=skip.xn--bcher-kva.org" {
			t.Fatalf("staged %q, want the ASCII anchor", rows)
		}
	}
}

func TestDenyAllowMalformedDownloadStagesNoRows(t *testing.T) {
	cfg := feedparse.DNSBLConfig{ABPFeed: true, ValidateConditional: func(row string) bool { return decider.ValidConditionalFeedRule(row, false) }}
	for _, line := range []string{"*$denyallow=", "||example.org^$denyallow=bad_domain.net", "*$important, denyallow=example.org"} {
		if rows := rowsOf(line, cfg); len(rows) != 0 {
			t.Errorf("%s staged malformed rows: %v", line, rows)
		}
	}
}

func TestDenyAllowMalformedRuleDoesNotSelectAdblock(t *testing.T) {
	for _, rule := range []string{"*$denyallow=", "|foo..org^$denyallow=skip.example.org"} {
		abp, err := feedparse.DNSBLFeedIsABP(strings.NewReader("router.lan\nad.example.org\n"+rule+"\n"), feedparse.DNSBLConfig{})
		if err != nil || abp {
			t.Fatalf("plain feed became Adblock: %t, %v", abp, err)
		}
	}
}

func TestDenyAllowOptionTextOutsideOptionsKeepsDownloadRows(t *testing.T) {
	cfg := feedparse.DNSBLConfig{ABPFeed: true, ICANN: feedparse.AnyTLD, ValidateConditional: func(row string) bool { return decider.ValidConditionalFeedRule(row, false) }}
	cases := map[string]string{
		"||example.org^ # see denyallow notes": "||example.org^ # see denyallow notes",
		"example.org # $denyallow=":            "example.org",
		"/ads|/$denyallow=skip.example.org/":   "/ads|/$denyallow=skip.example.org/",
	}
	for line, want := range cases {
		if rows := rowsOf(line, cfg); len(rows) != 1 || rows[0] != want {
			t.Errorf("%q staged %q, want %q", line, rows, want)
		}
	}
}

func TestDenyAllowIPAnchorStillSelectsAdblockForDNSBLIP(t *testing.T) {
	cfg := feedparse.DNSBLConfig{
		DNSBLIP:             true,
		ValidateConditional: func(row string) bool { return decider.ValidConditionalFeedRule(row, false) },
	}
	list := "||192.0.2.1^$denyallow=skip.example.org\n0.0.0.0 192.0.2.2\nexample.org\n"
	adblock, err := feedparse.DNSBLFeedIsABP(strings.NewReader(list), cfg)
	if err != nil || !adblock {
		t.Fatalf("Adblock DNSBLIP list detected as Adblock = %t, %v", adblock, err)
	}
}

func TestDenyAllowExactWildcardDoesNotAdmitWholeTLD(t *testing.T) {
	cfg := feedparse.DNSBLConfig{ABPFeed: true, ValidateConditional: func(row string) bool { return decider.ValidConditionalFeedRule(row, false) }}
	for _, rule := range []string{"|*.com^$denyallow=skip.com", "@@|*.com^$denyallow=skip.com"} {
		if rows := rowsOf(rule, cfg); len(rows) != 0 {
			t.Errorf("%s staged %q, want rejection", rule, rows)
		}
	}
}
