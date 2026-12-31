package update

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// The warning counts the rules the decider serves, under the length cap when "Limit Regex Length to 200 Characters" is
// on: a feed of 1,001 rules of more than 200 characters (and few instructions, within the feed's ceiling) is warned of
// with the cap off, and not with it on, which serves none of them.
func TestTheRegexCostWarningFollowsTheLengthCapSetting(t *testing.T) {
	t.Parallel()
	for _, capped := range []bool{false, true} {
		s := dnsblTree(t)
		long := make([]string, 1001)
		for i := range long {
			long[i] = fmt.Sprintf(`^x%d(?:%s){0}[0-9]$`, i, strings.Repeat("a", 200))
		}
		stagedRegex(t, s, "Long", long)
		settings := dnsblSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Long", "enabled", "deny"))}, dnsblPolicy(nil))
		settings["dns"]["regexCap"] = capped
		out, err := s.Build(context.Background(), DNSBLInput{Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		if warned := heavyIssue(out.Issues, "Long") != nil; warned == capped {
			t.Errorf("regexCap %v: warned = %v; want a warning only with the length cap off", capped, warned)
		}
	}
}
