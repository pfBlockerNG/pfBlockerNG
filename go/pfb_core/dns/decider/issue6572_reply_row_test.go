package decider

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#6572, #5146): the reply row of an answer that No AAAA hides
// GIVEN names on No AAAA in Baseline and in Group Policies, DNS Reply Logging and the resolver's counter on
// WHEN an AAAA query for each is asked, in any spelling and twice
// THEN each answer has one row that says noAAAA and is counted once, and an answer that No AAAA does not hide keeps its own row.
func TestAnAnswerThatNoAAAAHidesHasAReplyRow(t *testing.T) {
	b := baseline()
	b.set.Feeds = append(b.set.Feeds, contentOf("", "noaaaa", "1", ".base4.example"))
	b.with(kid, layer("p.kid", nil, func(l *Layer) {
		l.Set.Feeds = append(l.Set.Feeds, contentOf("", "noaaaa", "1", "kid4.example"))
		l.Set.SafeSearch = []dnsbl.SafeSearch{{Host: "own.example", A: "192.0.2.90", List: "safesearch"}}
		l.DNS["safeSearch"] = true
	}))
	b.with(parent, layer("p.off", nil, func(l *Layer) { l.Off = FeatureNoAAAA }))
	f := b.open(t)
	queue := make(chan dbTask, 8)
	f.module.dbWorker.Store(newDbWorker(f.module, queue))
	t.Cleanup(func() { f.module.dbWorker.Store(nil) })
	f.module.sqlite3ResolverCon.Store(true)
	for _, c := range []struct{ client, name, answer, policy string }{
		{other, "a.base4.example", "noAAAA", ""},
		{other, "B.Base4.ExAmple", "noAAAA", ""},
		{kid, "a.base4.example", "noAAAA", ""},
		{kid, "kid4.example", "noAAAA", ",p.kid,noaaaa,kid4.example"},
		{kid, "Kid4.example", "noAAAA", ",p.kid,noaaaa,kid4.example"},
		{kid, "own.example", "SOA", ",p.kid,safesearch,own.example"},
		{parent, "a.base4.example", real6, ""},
		{other, "kid4.example", real6, ""},
	} {
		for _, round := range []string{"first", "again"} {
			rows := rowsOf(t, b, f, c.client, c.name, RR_TYPE_AAAA)
			if len(rows) != 1 || !strings.Contains(strings.ToLower(rows[0]), strings.ToLower(","+c.name+","+c.client+","+c.answer+",")) || !strings.HasSuffix(rows[0], ",em0"+c.policy) {
				t.Errorf("%s asks %s, %s: %q, want one row with %s that ends in %q", c.client, c.name, round, rows, c.answer, ",em0"+c.policy)
			}
			if len(queue) != 1 {
				t.Errorf("%s asks %s, %s: counted %d times, want 1", c.client, c.name, round, len(queue))
			}
			for len(queue) > 0 {
				<-queue
			}
		}
	}
}
