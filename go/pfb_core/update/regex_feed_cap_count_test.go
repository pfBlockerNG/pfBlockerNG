package update

import (
	"fmt"
	"testing"
)

// The cap counts the regex rules the decider compiles, nothing else: a download of 10,000 such rules beside regex rows that
// fold to a domain and a $badfilter rule is at the cap, not over it, and is served.
func TestOnlyTheRegexRulesTheDeciderCompilesCountTowardTheCap(t *testing.T) {
	t.Parallel()
	b := newCapBox(t)
	feed := adblockFeed([]string{"new-a.example"}, 10_000, "newa")
	for i := range 3 {
		feed += fmt.Sprintf("/^ads%d\\.example\\.com$/\n", i) // folds to the domain ads<i>.example.com
	}
	feed += "/^gone[0-9]x0\\.example$/$badfilter\n"
	issues := b.update(t, map[string]string{"A": feed})
	if issue := capIssue(issues, "A"); issue != nil {
		t.Errorf("issues hold %+v; want no refusal: only 10,000 of the rows are regex rules the decider compiles", *issue)
	}
	if rows := b.body(t, "A"); !holds(rows, "new-a.example") {
		t.Errorf("A = %d rows; want its download served", len(rows))
	}
}
