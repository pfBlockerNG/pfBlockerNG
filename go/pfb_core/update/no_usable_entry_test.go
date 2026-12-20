package update

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// GIVEN feeds that were published
// WHEN their servers answer with text that is no list THEN each is an open failure of its parse, one Update after another, with
// the time it opened at; a Reload of the good copy says nothing about it; and it closes when the feed yields entries again, or
// is really empty.
func TestAFeedWithoutAUsableEntryIsOpenUntilItIsRepaired(t *testing.T) {
	const a, d = "feed/ipv4:A_v4 parse no_usable_entry 1000", "feed/dnsbl:D parse no_usable_entry 1000"
	fx := newLoopFixture(t)
	must(t, fx, manual(), 500, false)
	both := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4", "dnsbl:D"}}
	touch(t, filepath.Join(fx.src, "A.txt"), "<html>\n<body>This list has moved</body>\n</html>\n")
	touch(t, filepath.Join(fx.src, "D.txt"), "This list has been discontinued\n")
	must(t, fx, both, 1000, false)
	wantOpen(t, fx, "after the first Update", d, a)
	got, err := ReadFailures(fx.state)
	if err != nil || len(got) != 2 || fmt.Sprint(got[0].Params) != "map[lines:1 skipped:0]" || fmt.Sprint(got[1].Params) != "map[lines:3 skipped:0]" {
		t.Errorf("failures %+v, %v; want the lines with content of each as its params", got, err)
	}
	must(t, fx, both, 2000, false)
	wantOpen(t, fx, "after the next Update", d, a)
	must(t, fx, Request{Trigger: "manual", Scope: "both", Force: "parse"}, 3000, false)
	wantOpen(t, fx, "after a Reload", d, a)
	touch(t, filepath.Join(fx.src, "A.txt"), "# nothing today\n")
	must(t, fx, both, 4000, false)
	wantOpen(t, fx, "after A is really empty", d)
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n")
	must(t, fx, both, 5000, false)
	wantOpen(t, fx, "after D is repaired")
}

// GIVEN two DNSBL feeds of one domain, of which deduplication keeps one THEN neither is an issue.
// WHEN one of them answers with a sentence THEN the Update reports it as the notice on pfSense reads it, and its rows stay.
func TestAFeedWithoutAUsableEntryIsAnIssueOfTheUpdate(t *testing.T) {
	t.Parallel()
	b := newCapBox(t)
	if issues := b.update(t, map[string]string{"One": "ads.example\n", "Two": "ads.example\n"}); len(issues) != 0 {
		t.Fatalf("issues of a duplicate feed = %+v, want none", issues)
	}
	issues := b.update(t, map[string]string{"One": "Rate limit exceeded\n", "Two": "ads.example\n"})
	if len(issues) != 1 || issues[0].Resource != "feed/dnsbl:One" || issues[0].Stage != "parse" || issues[0].Code != "no_usable_entry" ||
		!strings.Contains(issues[0].Message, "last list, if any, stays") {
		t.Errorf("issues = %+v, want One's no_usable_entry, which says that its last list stays", issues)
	}
	if got := b.body(t, "One"); len(got) != 1 || got[0] != "ads.example" {
		t.Errorf("the rows of One = %q, want the last ones", got)
	}
}
