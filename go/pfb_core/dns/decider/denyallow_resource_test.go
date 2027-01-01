package decider

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

func TestDenyAllowSharedFallbackCountsEachOwner(t *testing.T) {
	s := newSnapshot()
	const count = 48
	var head *blockEntry
	for i := 0; i < count; i++ {
		head = &blockEntry{
			groupOwner: fmt.Sprint(i), hasGroupOwner: true,
			top1mFallback: head, apex: head,
		}
	}
	s.zoneDB["example.org"] = head
	if owners := missingEpochOwners(nil, s); len(owners) != count {
		t.Errorf("found %d owners, want %d", len(owners), count)
	}
}

func TestDenyAllowRAMChargeGrowsWithExclusions(t *testing.T) {
	exclusions := make([]string, 100)
	for i := range exclusions {
		exclusions[i] = fmt.Sprintf("skip-%d.example.org", i)
	}
	options := "denyallow=" + strings.Join(exclusions, "|")
	feed := dnsbl.Feed{Name: "F", Group: "G", Rows: []string{"||example.org^$" + options}}
	if got, want := ChargedBytes([]dnsbl.Feed{feed}, false), uint64(RELOAD_BYTES_PER_ENTRY+len(options)); got < want {
		t.Errorf("retained charge is %d, want at least %d", got, want)
	}
	other := feed
	other.Group = "Other"
	one := ChargedBytes([]dnsbl.Feed{feed}, false)
	two := ChargedBytes([]dnsbl.Feed{feed, other}, false)
	if two-one < uint64(len(options)+16*len(exclusions)) {
		t.Errorf("the second group adds %d bytes, want the retained exclusion text and slots", two-one)
	}

}
