package customsource

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

func TestReadIP(t *testing.T) {
	text := "# a comment\r\n\n192.0.2.7 # one\n 198.51.100.0/24\n192.0.2.1-192.0.2.9\nwww.Example.com #name\nbücher.example\n" +
		"2001:db8::1\n2001:db8::/32\nAS64500\n64500\n256.1.1.1\n192.0.2.0/33\n192.0.2.9-192.0.2.1\nhttp://a.example/x\n.example.com\nlocalhost\n::ffff:192.0.2.1"
	type line struct {
		n    int
		kind Kind
		val  string
	}
	for _, c := range []struct {
		kind string
		want []line
	}{
		{"ipv4", []line{{3, Address, "192.0.2.7"}, {4, Address, "198.51.100.0/24"}, {5, Address, "192.0.2.1-192.0.2.9"}, {6, Name, "www.example.com"},
			{7, Name, "xn--bcher-kva.example"}, {8, OtherFamily, "2001:db8::1"}, {9, OtherFamily, "2001:db8::/32"}, {10, ASNumber, "AS64500"}, {11, ASNumber, "64500"},
			{12, Invalid, "256.1.1.1"}, {13, Invalid, "192.0.2.0/33"}, {14, Invalid, "192.0.2.9-192.0.2.1"}, {15, Invalid, "http://a.example/x"},
			{16, Invalid, ".example.com"}, {17, Invalid, "localhost"}, {18, Invalid, "::ffff:192.0.2.1"}}},
		{"ipv6", []line{{3, OtherFamily, "192.0.2.7"}, {4, OtherFamily, "198.51.100.0/24"}, {5, OtherFamily, "192.0.2.1-192.0.2.9"}, {6, Name, "www.example.com"},
			{7, Name, "xn--bcher-kva.example"}, {8, Address, "2001:db8::1"}, {9, Address, "2001:db8::/32"}, {10, ASNumber, "AS64500"}, {11, ASNumber, "64500"},
			{12, Invalid, "256.1.1.1"}, {13, Invalid, "192.0.2.0/33"}, {14, Invalid, "192.0.2.9-192.0.2.1"}, {15, Invalid, "http://a.example/x"},
			{16, Invalid, ".example.com"}, {17, Invalid, "localhost"}, {18, Invalid, "::ffff:192.0.2.1"}}},
	} {
		var got []line
		for _, l := range Read(text, c.kind) {
			got = append(got, line{l.Number, l.Kind, l.Value})
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n have %v\n want %v", c.kind, got, c.want)
		}
	}
}

// A DNSBL source takes what the DNSBL parser reads of typed lines, and none of them is looked up.
func TestReadDNSBL(t *testing.T) {
	want := map[string]Kind{"example.com": Rule, "www.example.com # why": Rule, "||ads.example^": Rule, `/^ad[0-9]+\./`: Rule,
		"bücher.example": Rule, "no domain": Invalid, ".example.com": Rule, ".xyz # all of it": Rule, "xyz": Invalid, "AS64500": Invalid,
		"! a comment": Rule, "[Adblock Plus 2.0]": Rule, "192.0.2.1": Rule, "[Adblock Plus 2.0]\n||ads.example^": Rule,
		"[Adblock Plus 2.0]\nexample.com\n0.0.0.0 host.example.com": Rule, "[Adblock Plus 2.0]\n! c\n@@||ok.example^": Rule}
	if got := Read("[Adblock Plus 2.0]\n192.0.2.1", "dnsbl"); len(got) != 2 || got[1].Kind != Invalid {
		t.Errorf("an address under an Adblock header = %v, want it refused: the parser takes none there", got)
	}
	if got := Read("[Adblock Plus 2.0]\n.example.com", "dnsbl"); len(got) != 2 || got[1].Kind != Invalid {
		t.Errorf("a leading dot under an Adblock header = %v, want it refused: the parser reads no name there", got)
	}
	for text, want := range want {
		if got := Read(text, "dnsbl"); len(got) != 1+strings.Count(text, "\n") || slices.ContainsFunc(got, func(l Line) bool { return l.Kind != want }) {
			t.Errorf("Read(%q) = %v, want its lines of kind %d", text, got, want)
		}
	}
	if got := Read("# only\n\n", "dnsbl"); got != nil {
		t.Errorf("comments and blank lines = %v, want none", got)
	}
}

// Under an Adblock header, a hostname counts as the parser takes it there, but for its top-level domain, which only a run knows.
func TestReadTakesAHostRuleUnderAnAdblockHeader(t *testing.T) {
	for line, want := range map[string]Kind{"shop.example.com^": Rule, "shop.example.com^ # Bob": Rule, "bücher.example.com^": Rule,
		"shop.example.com^\t# Bob": Rule, "nas.lan^": Rule, "||my_host.example.com^": Rule, "my_host.example.com^": Invalid, "_dmarc.example.com^": Invalid,
		"_dmarc.example.com": Invalid, "a-.example.com^": Invalid,
		"192.0.2.1^": Invalid, "a shop.example.com^": Invalid, "com^": Invalid, "shop.example.com^$third-party": Invalid} {
		if got := Read("[Adblock Plus 2.0]\n"+line, "dnsbl"); len(got) != 2 || got[1].Kind != want {
			t.Errorf("Read of %q under an Adblock header = %v, want kind %d", line, got, want)
		}
	}
	if got := Read("shop.example.com^", "dnsbl"); len(got) != 1 || got[0].Kind != Invalid {
		t.Errorf("a host rule without the header = %v, want it refused: the parser takes none there", got)
	}
}

// A range with blanks in it is refused: the parser of the lists would take its first address alone.
func TestARangeWithBlanksIsRefused(t *testing.T) {
	for _, text := range []string{"192.0.2.1 - 192.0.2.9", "192.0.2.1 -192.0.2.9", "192.0.2.1- 192.0.2.9"} {
		if got := Read(text, "ipv4"); len(got) != 1 || got[0].Kind != Invalid {
			t.Errorf("Read(%q) = %v, want it refused", text, got)
		}
	}
}

func TestHasNames(t *testing.T) {
	for _, c := range []struct {
		text, kind string
		want       bool
	}{{"192.0.2.1\nwww.example.com", "ipv4", true}, {"192.0.2.1 # www.example.com", "ipv4", false}, {"www.example.com", "ipv6", true}, {"www.example.com", "dnsbl", false}} {
		if got := HasNames(c.text, c.kind); got != c.want {
			t.Errorf("HasNames(%q, %s) = %t", c.text, c.kind, got)
		}
	}
}

// A source of TLDs has one to a line, with an optional comment; it is told as DNSBL matches it: lower case, punycode, without a dot around it.
func TestReadTLDs(t *testing.T) {
	text := "# the worst\r\nxyz # spam\n.Top\nlan.\nco.uk#x\n\nрф\nexample.com\n*.zip\nco uk\n||xyz^\na/b\n.\n192.0.2.1\n123\nx..y\nxyz。\n．xyz"
	want := []Line{{2, Rule, "xyz"}, {3, Rule, "top"}, {4, Rule, "lan"}, {5, Rule, "co.uk"}, {7, Rule, "xn--p1ai"}, {8, Rule, "example.com"},
		{9, Invalid, "*.zip"}, {10, Invalid, "co uk"}, {11, Invalid, "||xyz^"}, {12, Invalid, "a/b"}, {13, Invalid, "."}, {14, Invalid, "192.0.2.1"},
		{15, Invalid, "123"}, {16, Invalid, "x..y"}, {17, Rule, "xyz"}, {18, Rule, "xyz"}}
	if got := Read(text, "tlds"); !reflect.DeepEqual(got, want) {
		t.Errorf("have %v\nwant %v", got, want)
	}
}

// A source of regular expressions has one to a line, told whole: its description names it in the logs. A tab is read as a space; one with any other control character cannot be stored.
func TestReadRegularExpressions(t *testing.T) {
	want := []Line{{2, Rule, `^ads[0-9]+\. # Ad servers`}, {4, Rule, `a\#b`}, {5, Rule, "a("}, {6, Rule, "^a # one two"}, {7, Invalid, "a\u200bb"}}
	if got := Read("# why\r\n  ^ads[0-9]+\\. # Ad servers \r\n\na\\#b\na(\n^a\t# one\ttwo\na\u200bb", "regex"); !reflect.DeepEqual(got, want) {
		t.Errorf("have %v\nwant %v", got, want)
	}
}

// Read takes each line that the Alerts page reads or writes: AlertsDomainListsTest.php runs the same fixture.
func TestReadTakesTheLinesOfTheAlertsPage(t *testing.T) {
	data, err := os.ReadFile("../../../tests/fixtures/custom_source_domain_lines.json")
	if err != nil {
		t.Fatal(err)
	}
	var sources map[string]struct {
		Header  string
		Stored  [][3]string
		Written []string
	}
	if err := json.Unmarshal(data, &sources); err != nil {
		t.Fatal(err)
	}
	if len(sources) != 2 {
		t.Fatalf("%d types of a source, want 2", len(sources))
	}
	hosts := map[string]string{"exact": "", "www": "www.", "below": "", "below www": "www.", "tld": ""}
	host := func(line string) string { return strings.ToLower(strings.Trim(line, "|.^")) }
	for name, source := range sources {
		want := map[string]string{} // the host of each line
		for _, line := range source.Written {
			want[line] = host(line)
		}
		for _, stored := range source.Stored {
			prefix, ok := hosts[stored[0]]
			if !ok {
				t.Fatalf("no kind %q", stored[0])
			}
			if want[stored[2]] = prefix + stored[1]; stored[0] == "tld" {
				want[stored[2]] = "lan"
			}
		}
		if len(want) < len(source.Written) || len(source.Written) == 0 {
			t.Fatalf("%s: %d lines", name, len(want))
		}
		parser := feedparse.DNSBLConfig{Custom: true, DNSBLIP: true, ParseMode: feedparse.ParseStrict, ICANN: feedparse.AnyTLD, ABPFeed: name == "adblock"}
		for line, want := range want {
			if got := Read(source.Header+"\n"+line, "dnsbl"); len(got) == 0 || got[len(got)-1].Number != 2 || got[len(got)-1].Kind != Rule {
				t.Errorf("%s: Read of %q = %v, want it taken", name, line, got)
			}
			if rows := feedparse.NewDNSBLParser(parser).Line(line + "\n").Rows; len(rows) != 1 || host(rows[0].Text) != want {
				t.Errorf("%s: the rows of %q = %v, want one for %s", name, line, rows, want)
			}
		}
	}
}
