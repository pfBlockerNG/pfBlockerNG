package update

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// A staged list over a per-feed regex cap is not served by a deny feed, whatever the parse stage did with it: a list
// staged before the caps (an upgrade), or while the feed permitted, and kept since because its download is unchanged or
// was refused. The Update reports it as a refusal at the cap, never as a heavy feed served whole. A permit feed of the
// same list is exempt, as at parse.
func TestAStagedListOverARegexCapIsRefusedForADenyFeedAtBuild(t *testing.T) {
	t.Parallel()
	var rules []string
	for i := range regexrules.REGEX_FEED_MAX_RULES + 1 {
		rules = append(rules, fmt.Sprintf(`r[0-9]x%d`, i))
	}
	for _, action := range []string{"deny", "permit"} {
		s := dnsblTree(t)
		stagedRegex(t, s, "Over", rules)
		out, err := s.Build(context.Background(), DNSBLInput{Settings: dnsblSettings([]any{dnsblGroup("G", "unbound", "",
			dnsblFeed("Over", "enabled", action))}, dnsblPolicy(nil))})
		if err != nil {
			t.Fatal(err)
		}
		issue := capIssue(out.Issues, "Over")
		if action == "deny" && (issue == nil || !strings.Contains(issue.Message, "10001 regex rules") ||
			heavyIssue(out.Issues, "Over") != nil) {
			t.Errorf("issues = %+v; want the deny feed's regex_cap_exceeded naming 10001 rules, and no heavy-feed warning",
				out.Issues)
		}
		if action == "permit" && issue != nil {
			t.Errorf("issues hold %+v; want no refusal for a permit feed", *issue)
		}
	}
}
