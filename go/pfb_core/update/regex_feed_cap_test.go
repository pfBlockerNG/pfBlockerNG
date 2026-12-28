package update

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedplan"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// regexBase is the first rune of each tag's regex rules, so that the rules of one tag are none of another's.
var regexBase = map[string]rune{"olda": 0x3400, "oldb": 0x3500, "newb": 0x3600, "newa": 0x4e00}

// regexRow is the tag's i-th regex rule: a rune and a digit class, 4 instructions, so that 10,000 of them stay under the
// ceiling on a feed's instructions and the count cap is what a test of it meets.
func regexRow(tag string, i int) string {
	return fmt.Sprintf(`\x{%x}[0-9]`, regexBase[tag]+rune(i))
}

// adblockFeed is an Adblock feed of domains and of regexes regex rules that no domain can stand for, each of tag.
func adblockFeed(domains []string, regexes int, tag string) string {
	var b strings.Builder
	b.WriteString("[Adblock Plus 2.0]\n")
	for _, d := range domains {
		fmt.Fprintf(&b, "||%s^\n", d)
	}
	for i := range regexes {
		fmt.Fprintf(&b, "/%s/\n", regexRow(tag, i))
	}
	return b.String()
}

// capBox is a DNSBL tree with a per-feed stage that reads its feeds from local files, and the Update log the stage writes.
type capBox struct {
	s     DNSBLSet
	stage *feedrun.Stage
	src   string
	log   *bytes.Buffer
}

func newCapBox(t *testing.T) capBox {
	t.Helper()
	b := capBox{s: dnsblTree(t), src: t.TempDir(), log: &bytes.Buffer{}}
	b.stage = &feedrun.Stage{Dirs: map[string]string{"dnsbl": b.s.FeedDir},
		Fetcher: &feedfetch.Fetcher{Policy: feedfetch.Policy{LocalDirs: []string{b.src}}}, Log: b.log}
	return b
}

// update runs one Update over the feeds, name to download: the Updater's per-feed loop, then the DNSBL build, and returns
// the issues of both.
func (b capBox) update(t *testing.T, feeds map[string]string) []apply.Issue {
	t.Helper()
	result, err := os.Create(filepath.Join(t.TempDir(), "result"))
	if err != nil {
		t.Fatal(err)
	}
	defer result.Close()
	u := &updater{stateDir: t.TempDir(), shared: sharedLists{stage: b.stage}, changed: map[string]bool{}, result: result}
	var rows []map[string]any
	for _, name := range slices.Sorted(maps.Keys(feeds)) {
		source := filepath.Join(b.src, name+".txt")
		touch(t, source, feeds[name])
		u.shared.plan.Items = append(u.shared.plan.Items, feedplan.Item{List: &feedset.List{Kind: "dnsbl", Stem: name, Name: name, Origin: feedset.Download,
			State: "enabled", Format: "auto", Source: "file://" + source, Denies: true}, Job: feedrun.Job{Ask: feedrun.Check}})
		rows = append(rows, dnsblFeed(name, "enabled", "deny"))
	}
	if err := u.runLists("dnsbl"); err != nil {
		t.Fatal(err)
	}
	var group []any
	for _, r := range rows {
		group = append(group, dnsblGroup("G_"+r["header"].(string), "unbound", "", r))
	}
	out, err := b.s.Build(context.Background(), DNSBLInput{Settings: dnsblSettings(group, dnsblPolicy(nil)), Changed: u.changed})
	if err != nil {
		t.Fatal(err)
	}
	return append(u.issues, out.Issues...)
}

// body is the feed's published rows, nil when the store holds none.
func (b capBox) body(t *testing.T, name string) []string {
	t.Helper()
	if _, err := b.s.Store.Current(dnsbl.FeedPrefix + name); err != nil {
		return nil
	}
	return bodyLines(t, b.s.Store, dnsbl.FeedPrefix+name)
}

func holds(rows []string, part string) bool {
	return slices.ContainsFunc(rows, func(r string) bool { return strings.Contains(r, part) })
}

// capIssue is the feed's regex-cap refusal among issues, if any.
func capIssue(issues []apply.Issue, name string) *apply.Issue {
	for i := range issues {
		if issues[i].Resource == "feed/dnsbl:"+name && issues[i].Code == "regex_cap_exceeded" {
			return &issues[i]
		}
	}
	return nil
}

// Scenario: a feed's download holds more regex rules than the cap of 10,000 per feed
// GIVEN feed A served at a version of one domain and three regex rules, and feed B served beside it
// WHEN one Update downloads a new A, of a new domain and 10,001 regex rules, and a new B
// THEN A keeps its whole previous version: its domain and its regex rules, its parsed rows byte for byte, and none of the
// new download; the Update reports the refusal as an issue (a GUI notice) and logs it, both naming A, its count and the cap;
// and B publishes its new content.
func TestAFeedOverTheRegexCapKeepsItsWholePreviousVersion(t *testing.T) {
	t.Parallel()
	b := newCapBox(t)
	b.update(t, map[string]string{"A": adblockFeed([]string{"old-a.example"}, 3, "olda"),
		"B": adblockFeed([]string{"old-b.example"}, 1, "oldb")})
	before := b.body(t, "A")
	if !holds(before, "old-a.example") || !holds(before, regexRow("olda", 2)) {
		t.Fatalf("A's first version = %q; want its domain and its regex rules served", before)
	}
	parsed := filepath.Join(b.s.FeedDir, "A.parsed.ndjson")
	rowsBefore, err := os.ReadFile(parsed)
	if err != nil {
		t.Fatal(err)
	}

	issues := b.update(t, map[string]string{"A": adblockFeed([]string{"new-a.example"}, 10_001, "newa"),
		"B": adblockFeed([]string{"new-b.example"}, 1, "newb")})

	if after := b.body(t, "A"); !reflect.DeepEqual(after, before) {
		t.Errorf("A after a download over the cap = %d rows (new domain served: %v); want its previous %d rows, whole",
			len(after), holds(after, "new-a.example"), len(before))
	}
	if rows, _ := os.ReadFile(parsed); !bytes.Equal(rows, rowsBefore) {
		t.Errorf("A's parsed rows changed (%d bytes, were %d); want the previous version's kept", len(rows), len(rowsBefore))
	}
	issue := capIssue(issues, "A")
	if issue == nil || !strings.Contains(issue.Message, "10001") || !strings.Contains(issue.Message, "10000") {
		t.Errorf("issues = %+v; want A's regex_cap_exceeded naming its 10001 regex rules and the 10000 cap", issues)
	}
	if log := b.log.String(); !strings.Contains(log, "A") || !strings.Contains(log, "10001") || !strings.Contains(log, "10000") {
		t.Errorf("log = %q; want the refusal of A with its 10001 regex rules and the 10000 cap", log)
	}
	if bRows := b.body(t, "B"); !holds(bRows, "new-b.example") || holds(bRows, "old-b.example") {
		t.Errorf("B = %q; want its new version published", bRows)
	}
}

// At the cap, 10,000 regex rules, the feed's new version is served whole, with no refusal.
func TestAFeedAtTheRegexCapIsServed(t *testing.T) {
	t.Parallel()
	b := newCapBox(t)
	b.update(t, map[string]string{"A": adblockFeed([]string{"old-a.example"}, 3, "olda")})
	issues := b.update(t, map[string]string{"A": adblockFeed([]string{"new-a.example"}, 10_000, "newa")})
	if rows := b.body(t, "A"); !holds(rows, "new-a.example") || !holds(rows, regexRow("newa", 9999)) || holds(rows, "old-a.example") {
		t.Errorf("A at the cap = %d rows (new domain %v, last regex %v); want its new version served", len(rows),
			holds(rows, "new-a.example"), holds(rows, regexRow("newa", 9999)))
	}
	if issue := capIssue(issues, "A"); issue != nil {
		t.Errorf("issues hold %+v; want no refusal at the cap", *issue)
	}
}

// With no previous version, a feed over the cap serves nothing, the refusal is reported and logged, and another feed of
// the same Update publishes its content.
func TestAFeedOverTheRegexCapWithNoPreviousVersionServesNothing(t *testing.T) {
	t.Parallel()
	b := newCapBox(t)
	issues := b.update(t, map[string]string{"A": adblockFeed([]string{"new-a.example"}, 10_001, "newa"),
		"B": adblockFeed([]string{"new-b.example"}, 1, "newb")})
	if rows := b.body(t, "A"); rows != nil {
		t.Errorf("A = %d rows; want nothing of it served", len(rows))
	}
	if capIssue(issues, "A") == nil {
		t.Errorf("issues = %+v; want A's regex_cap_exceeded", issues)
	}
	if log := b.log.String(); !strings.Contains(log, "10001") {
		t.Errorf("log = %q; want the refusal of A logged", log)
	}
	if rows := b.body(t, "B"); !holds(rows, "new-b.example") {
		t.Errorf("B = %q; want its content published", rows)
	}
}

// stagedRegex writes a feed's parsed rows as the per-feed stage publishes them: one Adblock row per regex rule.
func stagedRegex(t *testing.T, s DNSBLSet, name string, patterns []string) {
	t.Helper()
	var b strings.Builder
	for _, p := range patterns {
		line, _ := json.Marshal([]string{"a", "/" + p + "/"})
		b.Write(append(line, '\n'))
	}
	touch(t, filepath.Join(s.FeedDir, name+".parsed.ndjson"), b.String())
}

// ofInsts is a served regex rule of exactly insts instructions.
func ofInsts(t *testing.T, insts int) string {
	t.Helper()
	for n := range 200 {
		pattern := "x[0-9]" + strings.Repeat("a", n)
		if p, err := regexrules.Measure(pattern, false); err == nil && p.Insts == insts {
			return pattern
		}
	}
	t.Fatalf("no rule of %d instructions", insts)
	return ""
}

// heavyIssue is the feed's per-query cost warning among issues, if any.
func heavyIssue(issues []apply.Issue, name string) *apply.Issue {
	for i := range issues {
		if issues[i].Resource == "feed/dnsbl:"+name && issues[i].Code == "regex_feed_heavy" {
			return &issues[i]
		}
	}
	return nil
}

// Every query walks every regex rule served, so a feed of very many legal rules slows each lookup. A feed that serves more
// than 1,000 regex rules, or more than 10,000 instructions of them, is reported with its figures as an issue (a GUI
// notice); every rule of it is still served. At 1,000 rules and at 10,000 instructions no warning is given.
func TestAFeedOfManyServedRegexRulesIsWarnedOfAndServedWhole(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	count := func(n int, tag string) []string {
		var rules []string
		for i := range n {
			rules = append(rules, fmt.Sprintf(`%s[0-9]x%d`, tag, i)) // at most 8 instructions: 1,000 hold under 10,000
		}
		return rules
	}
	wide := func(last int) []string {
		var rules []string
		for i := range 10 { // 9,990 instructions, each rule its own
			rule := fmt.Sprintf(`(?:\w?){498}\x{%X}`, 0x4E00+i)
			if p, err := regexrules.Measure(rule, false); err != nil || p.Insts != 999 {
				t.Fatalf("Measure(%s) = %+v, %v; the test needs 999 instructions", rule, p, err)
			}
			rules = append(rules, rule)
		}
		return append(rules, ofInsts(t, last))
	}
	stagedRegex(t, s, "Many", count(1001, "many"))
	stagedRegex(t, s, "AtCount", count(1000, "at"))
	stagedRegex(t, s, "Wide", wide(11))
	stagedRegex(t, s, "AtInsts", wide(10))
	var group []map[string]any
	for _, name := range []string{"Many", "AtCount", "Wide", "AtInsts"} {
		group = append(group, dnsblFeed(name, "enabled", "deny"))
	}
	out, err := s.Build(context.Background(), DNSBLInput{Settings: dnsblSettings([]any{dnsblGroup("G", "unbound", "", group...)},
		dnsblPolicy(nil))})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"Many": "1001", "Wide": "10001"} {
		if issue := heavyIssue(out.Issues, name); issue == nil || !strings.Contains(issue.Message, want) {
			t.Errorf("issues = %+v; want %s's regex_feed_heavy naming %s", out.Issues, name, want)
		}
	}
	for _, name := range []string{"AtCount", "AtInsts"} {
		if issue := heavyIssue(out.Issues, name); issue != nil {
			t.Errorf("issues hold %+v; want no warning for %s, at the threshold", *issue, name)
		}
	}
	if rows := bodyLines(t, s.Store, dnsbl.FeedPrefix+"Many"); len(rows) != 1001 {
		t.Errorf("Many serves %d rows; want all 1001", len(rows))
	}
}
