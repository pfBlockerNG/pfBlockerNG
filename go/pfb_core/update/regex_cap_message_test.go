package update

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// The build's refusal of a feed over a regex cap names what holds the rules (the download, or the custom list) and the
// cap it is over: the rule count when that is over, which counts every rule; otherwise the instructions in all.
func TestTheBuildRefusalMessageNamesTheListAndTheCap(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		r          decider.RegexFeedRefusal
		want, nope []string
	}{
		{decider.RegexFeedRefusal{Feed: "F", Rules: 10_001, Insts: 40_004}, []string{"its download", "10001 regex rules"},
			[]string{"custom", "instructions in all"}},
		{decider.RegexFeedRefusal{Feed: "G_custom", Rules: 10_001, Custom: true}, []string{"the Custom Source"},
			[]string{"download"}},
		{decider.RegexFeedRefusal{Feed: "F", Rules: 11, Insts: 54_989}, []string{"54989 instructions in all", "50000"},
			[]string{"custom"}},
	} {
		message := regexCapMessage(c.r)
		for _, w := range c.want {
			if !strings.Contains(message, w) {
				t.Errorf("regexCapMessage(%+v) = %q; want it to say %q", c.r, message, w)
			}
		}
		for _, n := range c.nope {
			if strings.Contains(message, n) {
				t.Errorf("regexCapMessage(%+v) = %q; want no %q", c.r, message, n)
			}
		}
	}
}
