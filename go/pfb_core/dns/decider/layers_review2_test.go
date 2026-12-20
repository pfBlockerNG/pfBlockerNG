package decider

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#1617): a TOP1M-filtered feed lists a TOP1M name as a regular expression, and a later feed anchors it, exact as a TLD Exclusion. A client
// with TOP1M on is answered as if the filtered feed did not list the name: also for DS, which a regex entry blocks and a domain does not.
func TestASparedRegexDoesNotReachAClientWithTOP1MOn(t *testing.T) {
	kinds := func(feeds ...dnsbl.Feed) string {
		b := baseline()
		b.set.Feeds, b.set.Top1mEnabled, b.set.Top1m = feeds, true, []string{"popular.example"}
		b.set.TLDWildcard, b.set.TLDExclusions = true, []string{"popular.example"} // the later rule's anchor stays exact
		f := b.with(kid, layer("p.kid", nil, func(l *Layer) { l.Off = FeatureTop1m })).open(t)
		var said []string
		for _, row := range rowsOf(t, b, f, other, "popular.example", RR_TYPE_DS) {
			said = append(said, strings.SplitN(row, ",", 2)[0])
		}
		return strings.Join(said, " ")
	}
	filtered, later := feedOf("First", `/^popular\.example$/`), feedOf("Second", "||popular.example^")
	filtered.Top1m = true
	if with, without := kinds(filtered, later), kinds(later); with != without {
		t.Errorf("DS rows with the filtered regex %q, without it %q", with, without)
	}
}
