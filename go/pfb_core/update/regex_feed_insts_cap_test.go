package update

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// instsFeed is an Adblock feed of one domain and of regex rules of insts instructions in all: rules of 999 instructions,
// then one rule of the rest.
func instsFeed(t *testing.T, domain string, insts int) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "[Adblock Plus 2.0]\n||%s^\n", domain)
	for i := 0; insts > 999+20; i++ {
		rule := fmt.Sprintf(`(?:\w?){498}\x{%X}`, 0x4E00+i)
		if p, err := regexrules.Measure(rule, false); err != nil || p.Insts != 999 {
			t.Fatalf("Measure(%s) = %+v, %v; the test needs 999 instructions", rule, p, err)
		}
		fmt.Fprintf(&b, "/%s/\n", rule)
		insts -= 999
	}
	fmt.Fprintf(&b, "/%s/\n", ofInsts(t, insts))
	return b.String()
}

// Scenario: a feed's download holds regex rules of more instructions in all than the ceiling of 50,000 per feed
// GIVEN feed A served at a version of one domain and few regex rules, and feed B served beside it
// WHEN one Update downloads a new A, of a new domain and regex rules of 50,001 instructions, and a new B
// THEN A keeps its whole previous version, its parsed rows byte for byte; the Update reports the refusal as an issue (a GUI
// notice) and logs it, both naming its instructions and the ceiling; and B publishes its new content.
func TestAFeedOverTheRegexInstructionCeilingKeepsItsWholePreviousVersion(t *testing.T) {
	t.Parallel()
	b := newCapBox(t)
	b.update(t, map[string]string{"A": adblockFeed([]string{"old-a.example"}, 3, "olda"),
		"B": adblockFeed([]string{"old-b.example"}, 1, "oldb")})
	before := b.body(t, "A")
	parsed := filepath.Join(b.s.FeedDir, "A.parsed.ndjson")
	rowsBefore, err := os.ReadFile(parsed)
	if err != nil {
		t.Fatal(err)
	}

	issues := b.update(t, map[string]string{"A": instsFeed(t, "new-a.example", 50_001),
		"B": adblockFeed([]string{"new-b.example"}, 1, "newb")})

	if after := b.body(t, "A"); !reflect.DeepEqual(after, before) {
		t.Errorf("A after a download over the ceiling = %d rows (new domain served: %v); want its previous %d rows, whole",
			len(after), holds(after, "new-a.example"), len(before))
	}
	if rows, _ := os.ReadFile(parsed); !bytes.Equal(rows, rowsBefore) {
		t.Errorf("A's parsed rows changed (%d bytes, were %d); want the previous version's kept", len(rows), len(rowsBefore))
	}
	issue := capIssue(issues, "A")
	if issue == nil || !strings.Contains(issue.Message, "50001 instructions") || !strings.Contains(issue.Message, "50000") {
		t.Errorf("issues = %+v; want A's regex_cap_exceeded naming its 50001 instructions and the 50000 ceiling", issues)
	}
	if log := b.log.String(); !strings.Contains(log, "[ A ]") || !strings.Contains(log, "50001 instructions") {
		t.Errorf("log = %q; want the refusal of A with its 50001 instructions", log)
	}
	if bRows := b.body(t, "B"); !holds(bRows, "new-b.example") || holds(bRows, "old-b.example") {
		t.Errorf("B = %q; want its new version published", bRows)
	}
}

// At the ceiling, regex rules of 50,000 instructions in all, the feed's new version is served whole, with no refusal.
func TestAFeedAtTheRegexInstructionCeilingIsServed(t *testing.T) {
	t.Parallel()
	b := newCapBox(t)
	b.update(t, map[string]string{"A": adblockFeed([]string{"old-a.example"}, 3, "olda")})
	issues := b.update(t, map[string]string{"A": instsFeed(t, "new-a.example", 50_000)})
	if rows := b.body(t, "A"); !holds(rows, "new-a.example") || holds(rows, "old-a.example") {
		t.Errorf("A at the ceiling = %d rows (new domain %v); want its new version served", len(rows), holds(rows, "new-a.example"))
	}
	if issue := capIssue(issues, "A"); issue != nil {
		t.Errorf("issues hold %+v; want no refusal at the ceiling", *issue)
	}
}

// With no previous version, a feed over the ceiling serves nothing, the refusal is reported, and another feed of the same
// Update publishes its content.
func TestAFeedOverTheRegexInstructionCeilingWithNoPreviousVersionServesNothing(t *testing.T) {
	t.Parallel()
	b := newCapBox(t)
	issues := b.update(t, map[string]string{"A": instsFeed(t, "new-a.example", 50_001),
		"B": adblockFeed([]string{"new-b.example"}, 1, "newb")})
	if rows := b.body(t, "A"); rows != nil {
		t.Errorf("A = %d rows; want nothing of it served", len(rows))
	}
	if capIssue(issues, "A") == nil {
		t.Errorf("issues = %+v; want A's regex_cap_exceeded", issues)
	}
	if rows := b.body(t, "B"); !holds(rows, "new-b.example") {
		t.Errorf("B = %q; want its content published", rows)
	}
}
