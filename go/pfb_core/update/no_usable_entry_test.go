package update

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// GIVEN feeds that were published
// WHEN their servers answer with text that is no list THEN each is an open failure of its parse, one Update after another, with
// the time it opened at; a Reload of the good copy says nothing about it; and it closes when the feed yields entries again, or
// is really empty.
func TestAFeedWithoutAUsableEntryIsOpenUntilItIsRepaired(t *testing.T) {
	t.Parallel()
	const a, d = "feed/ipv4:A_v4 parse no_usable_entry 1000", "feed/dnsbl:D parse no_usable_entry 1000"
	fx := newLoopFixture(t)
	fx.settings["ingest"]["requireConverterScripts"] = false // on, the web page fails before its parse
	fx.reply(t)
	must(t, fx, manual(), 500, false)
	both := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4", "dnsbl:D"}}
	touch(t, filepath.Join(fx.src, "A.txt"), "<html>\n<body>This list has moved</body>\n<p>Ask us</p>\n</html>\n")
	touch(t, filepath.Join(fx.src, "D.txt"), "This list has been discontinued\n")
	must(t, fx, both, 1000, false)
	wantOpen(t, fx, "after the first Update", d, a)
	got, err := fx.failures()
	if err != nil || len(got) != 2 || fmt.Sprint(got[0].Params) != "map[lines:1 skipped:0]" || fmt.Sprint(got[1].Params) != "map[lines:2 skipped:0]" {
		t.Errorf("failures %+v, %v; want the unread lines of each as its params", got, err)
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

// GIVEN a feed whose server answers with a sentence
// WHEN its download then fails THEN both failures are open: no parse ran again. WHEN the server answers with the list it had before
// THEN both close, though that list is the one Core has.
func TestAFeedThatAnswersWithItsLastListAgainIsRepaired(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	must(t, fx, manual(), 500, false)
	source, onlyA := filepath.Join(fx.src, "A.txt"), Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}
	list, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	const sentence = "feed/ipv4:A_v4 parse no_usable_entry 1000"
	touch(t, source, "Rate limit exceeded\n")
	must(t, fx, onlyA, 1000, false)
	wantOpen(t, fx, "after the sentence", sentence)
	lose(t, source)
	must(t, fx, onlyA, 2000, false)
	wantOpen(t, fx, "after a failed download", "feed/ipv4:A_v4 download feed_fetch_failed 1000", sentence)
	touch(t, source, string(list))
	must(t, fx, onlyA, 3000, false)
	wantOpen(t, fx, "after the same list came back")

	touch(t, source, "Rate limit exceeded\n")
	must(t, fx, onlyA, 4000, false)
	wantOpen(t, fx, "after another sentence", strings.Replace(sentence, "1000", "4000", 1))
	touch(t, source, string(list))
	must(t, fx, onlyA, 5000, false)
	wantOpen(t, fx, "after the same list came back at once")
}

// GIVEN a feed that never had a list, whose first download failed
// WHEN a Reload, which has to download it, gets a sentence THEN the download's failure closes and the parse's is open, once,
// however many Reloads and Updates find it.
func TestAReloadThatDownloadsASentenceOpensItOnce(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	source := filepath.Join(fx.src, "A.txt")
	lose(t, source)
	must(t, fx, manual(), 1000, false)
	wantOpen(t, fx, "after the failed download", openA)
	touch(t, source, "Rate limit exceeded\n")
	for i, req := range []Request{{Trigger: "manual", Scope: "ip", Force: "parse"}, {Trigger: "manual", Scope: "ip", Force: "none"},
		{Trigger: "manual", Scope: "ip", Force: "parse"}} {
		must(t, fx, req, int64(2000+1000*i), false)
		wantOpen(t, fx, fmt.Sprintf("after Update %d", i+1), "feed/ipv4:A_v4 parse no_usable_entry 1000")
	}
}

// GIVEN a feed that never had a list, whose first download failed
// WHEN a Reload, which has to download it, gets a list over the regex cap THEN the download's failure closes and the parse's is
// open, once, also after another Reload.
func TestAReloadThatDownloadsARefusedListOpensItOnce(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	source := filepath.Join(fx.src, "D.txt")
	lose(t, source)
	must(t, fx, manual(), 1000, false)
	wantOpen(t, fx, "after the failed download", openD)
	var rules strings.Builder
	for i := range regexrules.REGEX_FEED_MAX_RULES + 1 {
		fmt.Fprintf(&rules, "/ads%d[a-z]/\n", i)
	}
	touch(t, source, rules.String())
	for at := int64(2000); at < 4000; at += 1000 {
		must(t, fx, Request{Trigger: "manual", Scope: "dnsbl", Force: "parse"}, at, false)
		wantOpen(t, fx, fmt.Sprintf("after the Reload at %d", at), "feed/dnsbl:D parse regex_cap_exceeded 1000")
	}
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
