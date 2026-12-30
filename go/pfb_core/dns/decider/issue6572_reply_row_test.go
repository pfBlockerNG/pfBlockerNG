package decider

import (
	"strings"
	"testing"
)

// Scenario (#6572): the reply row of an answer that No AAAA hides
// GIVEN names on No AAAA in Baseline and in a Group Policy, and DNS Reply Logging on
// WHEN an AAAA query for each is asked, twice THEN each answer has one row that says noAAAA, and an IPv6 address that is not hidden keeps its own.
func TestAnAnswerThatNoAAAAHidesHasAReplyRow(t *testing.T) {
	b := baseline()
	b.set.Feeds = append(b.set.Feeds, contentOf("", "noaaaa", "1", ".base4.example"))
	b.with(kid, layer("p.kid", nil, func(l *Layer) { l.Set.Feeds = append(l.Set.Feeds, contentOf("", "noaaaa", "1", "kid4.example")) }))
	f := b.open(t)
	for _, c := range []struct{ client, name, answer, policy string }{
		{other, "a.base4.example", "noAAAA", ""},
		{kid, "a.base4.example", "noAAAA", ""},
		{kid, "kid4.example", "noAAAA", ",p.kid,noaaaa,kid4.example"},
		{other, "kid4.example", real6, ""},
	} {
		for _, round := range []string{"first", "again"} {
			rows := rowsOf(t, b, f, c.client, c.name, RR_TYPE_AAAA)
			if len(rows) != 1 || !strings.Contains(rows[0], ","+c.name+","+c.client+","+c.answer+",") || !strings.HasSuffix(rows[0], ",em0"+c.policy) {
				t.Errorf("%s asks %s, %s: %q, want one row with %s that ends in %q", c.client, c.name, round, rows, c.answer, ",em0"+c.policy)
			}
		}
	}
}
