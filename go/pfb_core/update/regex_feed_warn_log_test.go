package update

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

// The warning of a feed's regex cost is written to the Update log too, naming the feed and its figures; a feed under the
// thresholds writes no line.
func TestTheRegexCostWarningIsWrittenToTheUpdateLog(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	var log bytes.Buffer
	s.Log = &log
	var many, few []string
	for i := range 1001 {
		many = append(many, fmt.Sprintf(`^many[0-9]x%d\.example$`, i))
	}
	for i := range 3 {
		few = append(few, fmt.Sprintf(`^few[0-9]x%d\.example$`, i))
	}
	stagedRegex(t, s, "Many", many)
	stagedRegex(t, s, "Few", few)
	settings := dnsblSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Many", "enabled", "deny"),
		dnsblFeed("Few", "enabled", "deny"))}, dnsblPolicy(nil))
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	got := log.String()
	if !strings.Contains(got, "[ DNSBL ] Many: 1001 regex rules of") || !strings.Contains(got, "all are still served") {
		t.Errorf("Update log = %q; want Many's warning with its 1001 rules", got)
	}
	if strings.Contains(got, "Few") {
		t.Errorf("Update log = %q; want no line for Few, under the thresholds", got)
	}
}
