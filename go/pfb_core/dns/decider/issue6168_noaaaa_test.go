package decider

import (
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario: a Custom Source on No AAAA
// GIVEN a name, a name with a leading dot and a TLD in sources on No AAAA, a public suffix among them
// WHEN each is asked, with Wildcard Blocking on or off and the names on the TLD Exclusion List
// THEN the name alone, or the name and everything under it, has no IPv6 address, and every name keeps its IPv4 address.
func TestASourceOnNoAAAAHidesIPv6AddressesAlone(t *testing.T) {
	for _, wildcard := range []bool{false, true} {
		b := baseline("ads.example")
		b.dns["tldWildcard"] = wildcard
		b.set.TLDWildcard, b.set.TLDExclusions = wildcard, []string{"v4.example", "v4all.example", "lan"}
		b.set.PSL = []byte(bldAuthority([]string{"com", "example", "uk", "co.uk", "lan"}))
		tlds := contentOf("tlds", "noaaaa", "1", "lan")
		tlds.Name = "Tlds"
		b.set.Feeds = append(b.set.Feeds, contentOf("", "noaaaa", "1", ".co.uk", ".v4all.example", "v4.example"), tlds)
		f := b.open(t)
		for name, want := range map[string]string{"v4.example": "nodata", "v4all.example": "nodata", "a.b.v4all.example": "nodata", "nas.lan": "nodata",
			"a.co.uk": "nodata", "sub.v4.example": real6, "xv4all.example": real6, "ads.example": "block"} {
			if got := asks(t, f, other, name, RR_TYPE_AAAA); got != want {
				t.Errorf("Wildcard Blocking %v: AAAA of %s = %s, want %s", wildcard, name, got, want)
			}
			if name == "ads.example" {
				continue
			}
			if got := asks(t, f, other, name, RR_TYPE_A); got != real {
				t.Errorf("Wildcard Blocking %v: A of %s = %s, want %s", wildcard, name, got, real)
			}
		}
	}
}

// GIVEN a name with a leading dot in one source on No AAAA and without it in the next WHEN a name under it is asked THEN the wider entry counts.
func TestTheWiderOfTwoNoAAAAEntriesCounts(t *testing.T) {
	b := baseline()
	second := contentOf("", "noaaaa", "2", "v4.example")
	second.Name = "Second"
	b.set.Feeds = append(b.set.Feeds, contentOf("", "noaaaa", "1", ".v4.example"), second)
	if got := asks(t, b.open(t), other, "a.v4.example", RR_TYPE_AAAA); got != "nodata" {
		t.Errorf("AAAA of a.v4.example = %s, want nodata", got)
	}
}

// GIVEN one source that a group has on No AAAA WHEN another group has it on Deny or on Permit THEN each use does its own.
func TestASourceOnNoAAAACanAlsoDenyOrPermit(t *testing.T) {
	uses := func(mode string) *layered {
		b := baseline("v4.example")
		second := contentOf("", mode, "3", "v4.example")
		second.Group = "DNSBL_Second"
		b.set.Feeds = append(b.set.Feeds, contentOf("", "noaaaa", "1", "v4.example"), second)
		return b
	}
	if got := asks(t, uses("").open(t), other, "v4.example", RR_TYPE_A); got != "nxdomain" {
		t.Errorf("Deny beside No AAAA: A = %s, want nxdomain", got)
	}
	f := uses("permit").open(t)
	if got := asks(t, f, other, "v4.example", RR_TYPE_A); got != real {
		t.Errorf("Permit beside No AAAA: A = %s, want %s", got, real)
	}
	if got := asks(t, f, other, "v4.example", RR_TYPE_AAAA); got != "nodata" {
		t.Errorf("Permit beside No AAAA: AAAA = %s, want nodata", got)
	}
}

// Scenario: No AAAA in Group Policies
// GIVEN sources on No AAAA in the groups of a policy and of Baseline WHEN the policy has No AAAA off
// THEN its own sources still count for its clients, those of the layers after it do not, and other clients keep Baseline's.
func TestAPolicyWithNoAAAAOffIgnoresTheSourcesOfLaterLayers(t *testing.T) {
	for _, off := range []bool{false, true} {
		b := baseline()
		b.set.Feeds = append(b.set.Feeds, contentOf("", "noaaaa", "1", "base4.example"))
		b.with(kid, layer("p.kid", nil, func(l *Layer) {
			l.Set.Feeds = append(l.Set.Feeds, contentOf("", "noaaaa", "1", ".kid4.example"))
			if off {
				l.Off = FeatureNoAAAA
			}
		}))
		f := b.open(t)
		base := "nodata"
		if off {
			base = real6
		}
		for _, c := range []struct{ client, name, want string }{
			{kid, "a.kid4.example", "nodata"}, {kid, "base4.example", base}, {other, "base4.example", "nodata"}, {other, "a.kid4.example", real6},
		} {
			if got := asks(t, f, c.client, c.name, RR_TYPE_AAAA); got != c.want {
				t.Errorf("off %v: %s asks %s = %s, want %s", off, c.client, c.name, got, c.want)
			}
		}
		if rows := rowsOf(t, b, f, kid, "b.kid4.example", RR_TYPE_AAAA); len(rows) != 1 || !strings.HasSuffix(rows[0], ",p.kid,noaaaa,.kid4.example") {
			t.Errorf("reply rows %q, want one that ends in p.kid,noaaaa,.kid4.example", rows)
		}
	}
}

// GIVEN sources on No AAAA alone WHEN the lists are built THEN no table that blocks or allows has a name of theirs, nor do the counts of the groups.
func TestASourceOnNoAAAAIsInNoTableThatBlocks(t *testing.T) {
	settings := &pfbSettings{pslFeedPrivatePolicy: "honor", pslFeedIcannPolicy: "honor"}
	s, err := snapshotFromSet(dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{contentOf("", "noaaaa", "1", "v4.example", ".v4all.example")}}, settings)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.dataDB) + len(s.zoneDB) + len(s.whiteDB) + len(s.feedGroupIndexDB); n != 0 || s.hasRules() {
		t.Errorf("%d entries in the tables that block or allow, want none", n)
	}
	var names []string
	for name, wildcard := range s.noAAAADB {
		if wildcard {
			name = "." + name
		}
		names = append(names, name)
	}
	if slices.Sort(names); !slices.Equal(names, []string{".v4all.example", "v4.example"}) {
		t.Errorf("the No AAAA table has %q", names)
	}
}
