package decider

import (
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// contentOf is a Custom Source whose lines are of the content given (issue #6162), in a group of its own with Logging logFlag.
func contentOf(content, mode, logFlag string, rows ...string) dnsbl.Feed {
	return dnsbl.Feed{Name: "Mine", Group: "DNSBL_Own", LogFlag: logFlag, Provenance: "user", Mode: mode, Content: content, Rows: rows}
}

// Scenario: a Custom Source of TLDs
// GIVEN a source of the TLDs lan, xyz and co.uk, with Wildcard Blocking off and co.uk a public suffix
// WHEN its group denies with it THEN each TLD and all of its subdomains are blocked, as by the TLD Blacklist, also what a feed allows;
// WHEN its group permits with it THEN they all resolve, also what a feed blocks as important.
func TestASourceOfTLDsCoversEachWholeTLD(t *testing.T) {
	names := []string{"lan", "a.lan", "b.a.lan", "xyz", "a.xyz", "co.uk", "a.co.uk"}
	feed := []string{"@@||a.xyz^", "@@||a.co.uk^"}
	b := baseline(feed...)
	b.set.PSL = []byte(bldAuthority([]string{"com", "example", "uk", "co.uk", "xyz"}))
	b.set.Feeds = append(b.set.Feeds, contentOf("tlds", "", "1", "co.uk", "lan", "xyz"))
	f := b.open(t)
	for _, name := range names {
		if got := asks(t, f, other, name, RR_TYPE_A); got != "block" {
			t.Errorf("Deny: %s = %s, want block", name, got)
		}
	}
	for _, name := range []string{"uk", "a.uk", "a.example", "notlan", "a.xyz.example"} {
		if got := asks(t, f, other, name, RR_TYPE_A); got != real {
			t.Errorf("Deny: %s = %s, want %s", name, got, real)
		}
	}
	b.rowsMu.Lock()
	if !slices.ContainsFunc(b.rows, func(row string) bool {
		return strings.Contains(row, "a.lan") && strings.Contains(row, "DNSBL_Own") && strings.Contains(row, "Mine")
	}) {
		t.Errorf("no row names the group and the source: %q", b.rows)
	}
	b.rowsMu.Unlock()

	b = baseline("||lan.example^", "||a.lan.example^$important", "||a.xyz^$important", "a.co.uk")
	b.set.PSL = []byte(bldAuthority([]string{"com", "example", "uk", "co.uk", "xyz"}))
	b.set.Feeds = append(b.set.Feeds, contentOf("tlds", "permit", "1", "co.uk", "lan", "xyz"))
	f = b.open(t)
	for name, want := range map[string]string{"a.xyz": real, "a.co.uk": real, "a.lan": real, "a.lan.example": "block"} {
		if got := asks(t, f, other, name, RR_TYPE_A); got != want {
			t.Errorf("Permit: %s = %s, want %s", name, got, want)
		}
	}
}

// Scenario: a Custom Source of regular expressions
// GIVEN patterns, the first match of which blocks, some with a description
// WHEN a group with NXDOMAIN and logging denies with it
// THEN the group's own Logging answers, and the rows name the group, and the source with the description of the pattern, or its line.
func TestASourceOfRegularExpressionsBlocks(t *testing.T) {
	b := baseline("@@||ads2.example^")
	b.set.Feeds = append(b.set.Feeds, contentOf("regex", "", "3", `000001 ^zz\.`, `000002 ^ads[0-9]+\. # Ad servers`, `000003 ^ads2\.`, `000004 track\.example$`))
	f := b.open(t)
	for name, want := range map[string]string{"ads1.example": "nxdomain", "ads2.example": "nxdomain", "x.track.example": "nxdomain", "example": real, "000001.example": real} {
		if got := asks(t, f, other, name, RR_TYPE_A); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	b.rowsMu.Lock()
	defer b.rowsMu.Unlock()
	for name, by := range map[string]string{"ads1.example": "Mine#ad_servers", "ads2.example": "Mine#ad_servers", "x.track.example": "Mine#regex_4"} {
		if !slices.ContainsFunc(b.rows, func(row string) bool {
			columns := strings.Split(row, ",")
			return slices.Contains(columns, name) && slices.Contains(columns, "DNSBL_Own") && slices.Contains(columns, by)
		}) {
			t.Errorf("no row of %s names DNSBL_Own and %s: %q", name, by, b.rows)
		}
	}
}

// GIVEN a source of regular expressions in a group that permits, and one in a Group Policy
// WHEN a feed blocks what a pattern matches THEN the pattern allows it, over $important too; a policy's applies to its clients alone.
func TestASourceOfRegularExpressionsPermits(t *testing.T) {
	b := baseline("||cdn.example^", "||cdn.shop.example^$important", "||other.example^")
	b.set.Feeds = append(b.set.Feeds, contentOf("regex", "permit", "1", `000001 ^cdn\.`))
	b.with(kid, layer("p.kid", nil, func(l *Layer) {
		l.Set.Feeds = append(l.Set.Feeds, contentOf("regex", "permit", "1", `000001 ^other\.`))
	}))
	f := b.open(t)
	for _, c := range [][3]string{{other, "cdn.example", real}, {other, "cdn.shop.example", real}, {other, "a.cdn.example", "block"},
		{other, "other.example", "block"}, {kid, "other.example", real}} {
		if got := asks(t, f, c[0], c[1], RR_TYPE_A); got != c[2] {
			t.Errorf("%s asks %s = %s, want %s", c[0], c[1], got, c[2])
		}
	}
}

// GIVEN a pattern that RE2 refuses, and one over the length cap WHEN the set is built THEN those alone are left out, and the names of the others stay.
func TestASourceOfRegularExpressionsLeavesOutWhatIsNotServed(t *testing.T) {
	long := "^" + strings.Repeat("a", regexrules.REGEX_STATIC_LEN_CAP) + "$"
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{contentOf("regex", "", "1", "000001 a(", "000002 "+long, "000003 ^ok$")}}
	for capped, want := range map[bool][]string{false: {"Mine#regex_2", "Mine#regex_3"}, true: {"Mine#regex_3"}} {
		result, err := buildFromSet(set, &pfbSettings{pslFeedPrivatePolicy: "honor", pslFeedIcannPolicy: "honor", regexCap: capped})
		if err != nil {
			t.Fatal(err)
		}
		if names, _ := bldPatterns(result.userRegexDB); !slices.Equal(names, want) || result.regexCount != len(want) {
			t.Errorf("length cap %t: %v, count %d; want %v", capped, names, result.regexCount, want)
		}
	}
}

// GIVEN a source of regular expressions WHEN the RAM gate charges the set THEN each pattern's program is charged, once for a source that two groups use.
func TestTheRAMGateChargesASourceOfRegularExpressions(t *testing.T) {
	pattern := `^(ads|track)[0-9]{1,20}\.`
	feed := contentOf("regex", "", "1", "000001 "+pattern+" # ads")
	second := feed
	second.Group = "DNSBL_Second"
	retained, entries := snapshotRetainedBytes(dnsbl.Set{Feeds: []dnsbl.Feed{feed, second}}, nil, false, 1<<40)
	if want := RELOAD_BYTES_PER_ENTRY + regexrules.RetainedBytes(pattern, false); entries != 1 || retained != uint64(want) {
		t.Errorf("%d bytes for %d entries, want %d for 1", retained, entries, want)
	}
}

// GIVEN the Regex List with the names and patterns of a source WHEN a policy turns the Regex List off THEN the source still blocks.
func TestTheRegexSwitchOfAPolicyLeavesASourceAlone(t *testing.T) {
	b := baseline()
	b.dns, b.policy = coretest.Settings()
	b.policy["regex"], b.policy["regexList"] = true, listOf("pattern", `^list\.`)
	b.set.Feeds = append(b.set.Feeds, contentOf("regex", "", "1", `000001 ^list\.`, `000002 ^mine\.`))
	b.with(kid, layer("p.kid", nil, func(l *Layer) { l.Off = FeatureRegex }))
	f := b.open(t)
	for _, name := range []string{"list.example", "mine.example"} {
		if got := asks(t, f, kid, name, RR_TYPE_A); got != "block" {
			t.Errorf("%s = %s, want block", name, got)
		}
	}
}
