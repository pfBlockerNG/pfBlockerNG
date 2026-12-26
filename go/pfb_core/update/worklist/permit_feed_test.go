package worklist

import (
	"path/filepath"
	"testing"
)

// A DNSBL feed of the permit action is run as a permit feed, and one of the deny action is not: the stage needs it to tell
// the rows the decider compiles as regex rules.
func TestADNSBLPermitFeedIsRunAsOne(t *testing.T) {
	c := newCategoryFixture(t)
	row := func(header, action string) map[string]any {
		return map[string]any{"header": header, "state": "enabled", "format": "auto", "action": action,
			"url": "file://" + filepath.Join(c.db, header), "credentials": ""}
	}
	c.in.Settings["feeds/dnsbl"] = map[string]any{"groups": []any{map[string]any{"name": "Ads", "action": "unbound",
		"updateFrequency": "01hour", "customList": "", "entries": []any{row("Allow", "permit"), row("Block", "deny")}}}}
	in := c.in
	in.Trigger, in.Scope, in.Force = "manual", "dnsbl", "none"
	got := map[string]bool{}
	for _, item := range build(t, in).Items {
		got[item.Feed.ID] = item.Feed.Permit
	}
	if !got["dnsbl:Allow"] || got["dnsbl:Block"] {
		t.Errorf("permit by feed = %v; want dnsbl:Allow a permit feed and dnsbl:Block not", got)
	}
}
