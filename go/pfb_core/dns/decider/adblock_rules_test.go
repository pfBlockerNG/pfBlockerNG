// The build reads Adblock rules one at a time, so it holds no list of those that name a domain beside its tables (issue #6776).
package decider

import (
	"fmt"
	"iter"
	"runtime"
	"strings"
	"testing"
)

// A plain name costs the build its place in a table alone; an Adblock rule must cost no more.
func TestTheBuildHoldsNoListOfAllAdblockRules(t *testing.T) {
	const n = 100_000
	heldPerRow := func(format string) float64 {
		rows := make([]string, n)
		for i := range rows {
			rows[i] = fmt.Sprintf(format, i)
		}
		live := func() uint64 {
			var m runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m)
			return m.HeapAlloc
		}
		before, most := live(), uint64(0)
		reader := func(string) iter.Seq2[string, error] {
			return func(yield func(string, error) bool) {
				for _, row := range rows {
					if !yield(row, nil) {
						return
					}
				}
				most = max(most, live()) // what the build holds once it has read all rows
			}
		}
		manifest := buildManifest{feeds: []manifestFeed{{raw: "r", feed: "F", group: "G", logFlag: "1", mode: "deny", provenance: "feed"}}}
		config := buildConfig{pslFeedPrivatePolicy: "honor", pslFeedIcannPolicy: "honor", builtinLogFlag: "1"}
		result, err := build(manifest, config, reader, false, lineSeq(nil))
		if err != nil || result.counts != n {
			t.Fatalf("%v, %d entries, want %d", err, result.counts, n)
		}
		runtime.KeepAlive(rows)
		return float64(most-before) / n
	}
	plain, adblock := heldPerRow("name%06d.example"), heldPerRow("||name%06d.example^")
	t.Logf("held for each row: plain %.0f B, Adblock %.0f B", plain, adblock)
	if adblock > plain*3/2 {
		t.Errorf("the build holds %.0f B for each Adblock row and %.0f B for each plain one", adblock, plain)
	}
}

// A $badfilter rule takes out the feed rule it names wherever the two stand, also in another feed; every other rule counts, and a
// line that is no rule is tallied once although the rows are read twice.
func TestEveryAdblockRuleCountsOnce(t *testing.T) {
	const n = 100
	first, second := make([]string, 0, n), []string{"||gone0.example^$badfilter", "||gone1.example^$badfilter", "||bad_ü.example^$badfilter"}
	first = append(first, "||gone0.example^")
	for i := range n {
		first = append(first, fmt.Sprintf("||kept%d.example^", i))
	}
	first = append(first, "||gone1.example^", `/^ads[0-9]+\.example$/`, "@@||fine.example^")
	bodies := map[string][]string{"first": first, "second": second}
	row := func(name string) manifestFeed {
		return manifestFeed{raw: name, feed: name, group: "G", logFlag: "1", mode: "deny", provenance: "feed"}
	}
	config := buildConfig{pslFeedPrivatePolicy: "honor", pslFeedIcannPolicy: "honor", builtinLogFlag: "1"}
	for _, order := range [][]manifestFeed{{row("first"), row("second")}, {row("second"), row("first")}} {
		result, err := build(buildManifest{feeds: order}, config, func(raw string) iter.Seq2[string, error] { return lineSeq(bodies[raw]) }, false, lineSeq(nil))
		if err != nil {
			t.Fatal(err)
		}
		if len(result.zoneDB) != n || result.zoneDB["gone0.example"] != nil || result.zoneDB["gone1.example"] != nil {
			t.Errorf("%d wildcard names, want %d without the two that $badfilter takes out", len(result.zoneDB), n)
		}
		if result.regexDB.len() != 1 || len(result.whiteDB) != 1 || !result.importantRules {
			t.Errorf("%d regex rules, %d allows, bands compared: %t; want 1, 1, true", result.regexDB.len(), len(result.whiteDB), result.importantRules)
		}
		if got := result.rejects[[2]string{"second", "G"}]["shape"]; got != 1 {
			t.Errorf("the line that is no rule is tallied %d times, want once", got)
		}
	}
}

// The log names the first rule that matches, so the user's allow regexes stay in the order of the lists, whether a list is on Deny or on Permit.
func TestTheUsersAllowRegexesKeepTheOrderOfTheLists(t *testing.T) {
	bodies := map[string][]string{"a": {`@@/^a[0-9]+\./`}, "b": {`/^b[0-9]+\./`, "plain.example", `/^c[0-9]+\./`}, "d": {`@@/^d[0-9]+\./`}}
	var feeds []manifestFeed
	for _, name := range []string{"a", "b", "d"} {
		mode := "deny"
		if name == "b" {
			mode = "permit"
		}
		feeds = append(feeds, manifestFeed{raw: name, feed: name, group: "G", logFlag: "1", mode: mode, provenance: "user"})
	}
	result := bldMustBuild(t, feeds, newBuildConfig(), func(raw string) iter.Seq2[string, error] { return lineSeq(bodies[raw]) })
	var got string
	for _, entry := range result.userAllowRegexDB.items() {
		_, rule, _ := strings.Cut(entry.re.String(), "^")
		got += rule[:1]
	}
	if got != "abcd" {
		t.Errorf("the rules are in the order %q, want abcd", got)
	}
}
