package feedparse_test

import (
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

func rowsOf(line string, cfg feedparse.DNSBLConfig) (rows []string) {
	for _, r := range feedparse.NewDNSBLParser(cfg).Line(line + "\r\n").Rows {
		rows = append(rows, r.Text)
	}
	return rows
}

// blocks is whether a DNS server with the feeds blocks each of names.
func blocks(t *testing.T, feeds []dnsbl.Feed, names ...string) []bool {
	t.Helper()
	return blocksInSet(t, dnsbl.Set{Feeds: feeds}, names...)
}

func blocksInSet(t *testing.T, set dnsbl.Set, names ...string) (blocked []bool) {
	t.Helper()
	resolved := netip.MustParseAddr("192.0.2.80")
	forward := func(query []byte) []byte {
		var m dnsmessage.Message
		if err := m.Unpack(query); err != nil {
			t.Error(err)
			return nil
		}
		m.Response = true
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
			Body: &dnsmessage.AResource{A: resolved.As4()}}}
		b, _ := m.Pack()
		return b
	}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	psl := []byte("// ===BEGIN ICANN DOMAINS===\ncom\nnet\norg\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n// ===END PRIVATE DOMAINS===\n")
	set.BuiltinLogFlag, set.PSL = "1", psl
	if _, err := decider.WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatal(err)
	}
	f, err := decider.Open(decider.Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, name := range names {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		wire, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(f.Resolve(wire, "127.0.0.1", forward, "udp", "127.0.0.1", "")); err != nil || len(reply.Answers) != 1 {
			t.Fatalf("the answer for %s = %+v, %v; want one record", name, reply.Answers, err)
		}
		a, ok := reply.Answers[0].Body.(*dnsmessage.AResource)
		if !ok || reply.Answers[0].Header.Name != q.Questions[0].Name {
			t.Fatalf("unexpected answer for %s: %+v", name, reply.Answers[0])
		}
		address := netip.AddrFrom4(a.A)
		if address != resolved && address != netip.IPv4Unspecified() {
			t.Fatalf("unexpected A address for %s: %v", name, address)
		}
		blocked = append(blocked, address != resolved)
	}
	return blocked
}

// GIVEN a rule with a comment, as "+" on the Alerts page writes it, in a Custom Source WHEN the source denies or permits THEN the DNS answer for a
// name below the host follows it (issue #6162).
func TestATypedRuleWithACommentDecides(t *testing.T) {
	typed := feedparse.DNSBLConfig{Custom: true, ABPFeed: true, DNSBLIP: true, ParseMode: feedparse.ParseStrict}
	for _, c := range []struct{ line, name string }{
		{"||shop.example.com^", "a.shop.example.com."},
		{"||shop.example.com^ # Bob", "a.shop.example.com."},
		{"||shop.example.com^\t# Bob", "a.shop.example.com."},
		{"||t.example.net^ # CNAME for (shop.example.com)", "a.t.example.net."},
		{"||my_shop.example.com^ # Bob # and Eve", "a.my_shop.example.com."},
	} {
		for mode, blocked := range map[string]bool{"deny": true, "permit": false} {
			t.Run(mode+" "+c.line, func(t *testing.T) {
				feeds := []dnsbl.Feed{{Name: "Mine", Group: "DNSBL_Mine", LogFlag: "1", Provenance: "user", Mode: mode, Rows: rowsOf(c.line, typed)}}
				if mode == "permit" {
					feeds = append(feeds, dnsbl.Feed{Name: "Ads", Group: "DNSBL_Ads", LogFlag: "1", Mode: "deny", Rows: []string{"||example.com^", "||example.net^"}})
				}
				if got := blocks(t, feeds, c.name)[0]; got != blocked {
					t.Errorf("%s is blocked: %t, want %t", c.name, got, blocked)
				}
			})
		}
	}
}

// GIVEN a Custom List of plain names and Adblock rules WHEN it has no Adblock header THEN each line works; under a header, a name
// with a dot is refused (issue #6758). The help of the list says both.
func TestATypedListMixesNamesAndAdblockRules(t *testing.T) {
	lines := []string{"example.com", ".example.net", "||example.org^", "@@||ok.example.org^", `/^ads[0-9]+\./`}
	var rows []string
	for _, l := range lines {
		rows = append(rows, rowsOf(l, feedparse.DNSBLConfig{Custom: true, DNSBLIP: true, ParseMode: feedparse.ParseStrict, ICANN: feedparse.AnyTLD})...)
	}
	names := []string{"example.com.", "a.example.com.", "example.net.", "a.example.net.", "a.example.org.", "ok.example.org.", "ads12.example.com.", "ads.example.com."}
	got := blocks(t, []dnsbl.Feed{{Name: "Mine", Group: "DNSBL_Mine", LogFlag: "1", Provenance: "user", Mode: "deny", Rows: rows}}, names...)
	if want := []bool{true, false, true, true, true, false, true, false}; !reflect.DeepEqual(got, want) {
		t.Errorf("blocked %v of %v, want %v", got, names, want)
	}
	for header, refused := range map[string][]string{"": nil, "[Adblock Plus 2.0]\n": {".example.net"}} {
		var bad []string
		for _, l := range customsource.Read(header+strings.Join(lines, "\n"), "dnsbl") {
			if l.Kind == customsource.Invalid {
				bad = append(bad, l.Value)
			}
		}
		if !reflect.DeepEqual(bad, refused) {
			t.Errorf("header %q: refused %q, want %q", header, bad, refused)
		}
	}
}

// GIVEN a line with a # that is no comment of a rule, or a rule of a downloaded feed WHEN it is parsed THEN its text stays as it is.
func TestOnlyATypedRuleLosesItsComment(t *testing.T) {
	for _, c := range []struct{ line, typed string }{
		{"||shop.example.com^ # Bob", "||shop.example.com^"},
		{"@@||shop.example.com^$important # Bob", "@@||shop.example.com^$important"},
		{"@@|shop.example.com^| # Bob", "@@|shop.example.com^|"}, // issue #6586
		{"||shop.example.com^#Bob", "||shop.example.com^#Bob"},
		{"/^ads #[0-9]+/", "/^ads #[0-9]+/"},
		{"shop.example.com## .ad #top", "shop.example.com## .ad #top"},
		{"shop.example.com##.ad #top", "shop.example.com##.ad #top"},
	} {
		for _, header := range []bool{true, false} {
			for custom, want := range map[bool]string{true: c.typed, false: c.line} {
				if got := rowsOf(c.line, feedparse.DNSBLConfig{Custom: custom, ABPFeed: header, ParseMode: feedparse.ParseStrict}); !reflect.DeepEqual(got, []string{want}) {
					t.Errorf("%q, typed %t, Adblock header %t: rows %q, want %q", c.line, custom, header, got, want)
				}
			}
		}
	}
}

// issue #6586: the Unicode name of an exact exception is staged as punycode, as that of any other Adblock rule.
func TestExactExceptionWithAUnicodeName(t *testing.T) {
	for _, custom := range []bool{true, false} {
		if got := rowsOf("@@|bücher.example^|", feedparse.DNSBLConfig{Custom: custom, ParseMode: feedparse.ParseStrict}); !reflect.DeepEqual(got, []string{"@@|xn--bcher-kva.example^|"}) {
			t.Errorf("typed %t: rows %q", custom, got)
		}
	}
}

// issue #6787: a comment behind an expression between slashes goes too, and a # of the expression stays.
func TestATypedExpressionLosesItsComment(t *testing.T) {
	for line, want := range map[string]string{
		"/^ads[0-9]/$ important, important # a": "/^ads[0-9]/$ important, important",
		"/^ads[0-9]/ # Bob":                     "/^ads[0-9]/",
		"/^ads[0-9]/\t# see /b/ # and Eve":      "/^ads[0-9]/",
		"@@/^ok#?[0-9]/$important # Bob":        "@@/^ok#?[0-9]/$important",
		"/^ads #[0-9]+/$important # of / Bob":   "/^ads #[0-9]+/$important",
	} {
		for _, header := range []bool{true, false} {
			if got := rowsOf(line, feedparse.DNSBLConfig{Custom: true, ABPFeed: header, ParseMode: feedparse.ParseStrict}); !reflect.DeepEqual(got, []string{want}) {
				t.Errorf("%q, Adblock header %t: rows %q, want %q", line, header, got, want)
			}
		}
	}
}
