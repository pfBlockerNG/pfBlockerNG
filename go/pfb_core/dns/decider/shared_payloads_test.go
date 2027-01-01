// Names with equal payloads share one, in the build and in the file (issue #6776): a payload costs several times what its name does.
package decider

import (
	"fmt"
	"iter"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// builtAndLoaded is the snapshot of set as built, and as Core loads it from the file.
func builtAndLoaded(t *testing.T, set dnsbl.Set) map[string]*snapshot {
	t.Helper()
	dns, policy := coretest.Settings()
	settings, _, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	built, err := snapshotFromSet(set, settings)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]*snapshot{"built": built, "loaded": named(loaded, built)}
}

// payloadSet is two feeds that list many names each, exact and wildcard, and one more with TOP1M, over a feed below it.
func payloadSet() dnsbl.Set {
	set := smallSet()
	plain := dnsbl.Feed{Name: "Plain", Group: "DNSBL_P", LogFlag: "1"}
	rules := dnsbl.Feed{Name: "Rules", Group: "DNSBL_R", LogFlag: "2"}
	top := dnsbl.Feed{Name: "Top", Group: "DNSBL_T", LogFlag: "1", Top1m: true}
	below := dnsbl.Feed{Name: "Below", Group: "DNSBL_B", LogFlag: "1"}
	for i := range 50 {
		plain.Rows = append(plain.Rows, fmt.Sprintf("p%d.example", i))
		rules.Rows = append(rules.Rows, fmt.Sprintf("||r%d.example^", i))
		top.Rows = append(top.Rows, fmt.Sprintf("||t%d.example^", i), fmt.Sprintf("x%d.example", i))
	}
	rules.Rows = append(rules.Rows, `/^p7\.example$/`) // folds into the name Plain lists
	below.Rows = append(below.Rows, "||t0.example^", "||t1.example^", "||t2.example^")
	set.Feeds = []dnsbl.Feed{plain, rules, top, below}
	return set
}

func TestNamesWithEqualPayloadsShareOne(t *testing.T) {
	for name, s := range builtAndLoaded(t, payloadSet()) {
		t.Run(name, func(t *testing.T) {
			payloads := map[*blockEntry]int{}
			for _, db := range []map[string]*blockEntry{s.dataDB, s.zoneDB} {
				for _, e := range db {
					payloads[e]++
				}
			}
			if len(s.dataDB) != 100 || len(s.zoneDB) != 100 {
				t.Fatalf("%d exact and %d wildcard names, want 100 and 100", len(s.dataDB), len(s.zoneDB))
			}
			// Plain, Plain with the regex mark, Rules, Top's exact names, Top's wildcards, and those of them that Below lists too.
			if len(payloads) != 6 {
				t.Errorf("200 names have %d payloads, want 6", len(payloads))
			}
		})
	}
}

// What one name adds to its payload must not reach the other names that had an equal one.
func TestASharedPayloadIsNotChangedForItsOtherNames(t *testing.T) {
	for name, s := range builtAndLoaded(t, payloadSet()) {
		t.Run(name, func(t *testing.T) {
			for i := range 50 {
				key := fmt.Sprintf("p%d.example", i)
				if got, want := s.dataDB[key].regex, i == 7; got != want {
					t.Errorf("%s: regex mark %t, want %t", key, got, want)
				}
				if key = fmt.Sprintf("x%d.example", i); s.dataDB[key].hasTop1m {
					t.Errorf("%s: an exact name holds the TOP1M set of the wildcards", key)
				}
				key = fmt.Sprintf("t%d.example", i)
				entry := s.zoneDB[key]
				if !entry.hasTop1m || entry.top1m == nil {
					t.Errorf("%s: no TOP1M set", key)
				}
				if got, want := entry.top1mFallback != nil, i < 3; got != want {
					t.Errorf("%s: a fallback %t, want %t", key, got, want)
				}
				if key = fmt.Sprintf("r%d.example", i); s.zoneDB[key].hasTop1m {
					t.Errorf("%s: TOP1M on a feed without it", key)
				}
			}
		})
	}
}

// The names of a less common kind share too: those with the regex mark, and those that TOP1M took out, which can be as many as TOP1M lists.
func TestMarkedAndSparedNamesShareTheirPayloads(t *testing.T) {
	set := smallSet()
	set.Top1m = []string{"s1.example", "s2.example"}
	set.Feeds = []dnsbl.Feed{
		{Name: "Plain", Group: "DNSBL_P", LogFlag: "1", Rows: []string{"m1.example", "m2.example"}},
		{Name: "Rules", Group: "DNSBL_R", LogFlag: "1", Rows: []string{`/^m1\.example$/`, `/^m2\.example$/`, `/^e1\.example$/`, `/^e2\.example$/`}},
		{Name: "Top", Group: "DNSBL_T", LogFlag: "1", Top1m: true, Rows: []string{"s1.example", "s2.example"}},
	}
	for name, s := range builtAndLoaded(t, set) {
		for _, pair := range []struct {
			what string
			a, b *blockEntry
		}{
			{"marked names of a plain feed", s.dataDB["m1.example"], s.dataDB["m2.example"]},
			{"names of a regex rule alone", s.dataDB["e1.example"], s.dataDB["e2.example"]},
			{"names that TOP1M took out", s.top1mSpared["s1.example"], s.top1mSpared["s2.example"]},
		} {
			if pair.a == nil || pair.a != pair.b {
				t.Errorf("%s, %s: payloads %p and %p, want one", name, pair.what, pair.a, pair.b)
			}
		}
	}
}

// What answers in place of a payload is part of it: names that one feed lists share nothing when other feeds list them below it.
func TestEqualPayloadsOverOtherFeedsKeepTheirOwn(t *testing.T) {
	set := smallSet()
	set.Feeds = []dnsbl.Feed{
		{Name: "Top", Group: "DNSBL_T", LogFlag: "1", Top1m: true, Rows: []string{"||t1.example^", "||t2.example^", "||t3.example^"}},
		{Name: "Hosts", Group: "DNSBL_H", LogFlag: "1", Rows: []string{".h1.example^", ".h2.example^", ".h3.example^"}},
		{Name: "Low1", Group: "DNSBL_1", LogFlag: "1", Rows: []string{"||t1.example^", "||h1.example^"}},
		{Name: "Low2", Group: "DNSBL_2", LogFlag: "1", Rows: []string{"||t2.example^", "||h2.example^"}}, // another group
		{Name: "Low3", Group: "DNSBL_1", LogFlag: "2", Rows: []string{"||t3.example^", "||h3.example^"}}, // another log mode
	}
	for name, s := range builtAndLoaded(t, set) {
		t.Run(name, func(t *testing.T) {
			for i, want := range []struct{ feed, group, log string }{{"Low1", "DNSBL_1", "1"}, {"Low2", "DNSBL_2", "1"}, {"Low3", "DNSBL_1", "2"}} {
				for what, low := range map[string]*blockEntry{
					"fallback": s.zoneDB[fmt.Sprintf("t%d.example", i+1)].top1mFallback,
					"apex":     s.zoneDB[fmt.Sprintf("h%d.example", i+1)].apex,
				} {
					if low == nil {
						t.Errorf("name %d has no %s", i+1, what)
						continue
					}
					if at := s.feedGroupIndexDB[low.index]; at.feed != want.feed || at.group != want.group || low.log != want.log {
						t.Errorf("name %d: %s %+v with log %s, want %+v", i+1, what, at, low.log, want)
					}
				}
			}
		})
	}
}

// One feed of one group can come in two rows: as a download and as what the user lists.
func TestRowsOfOneFeedKeepTheirOwnLogAndBand(t *testing.T) {
	config := buildConfig{pslFeedPrivatePolicy: "honor", pslFeedIcannPolicy: "honor", builtinLogFlag: "1"}
	row := func(raw, log, provenance string) manifestFeed {
		return manifestFeed{raw: raw, feed: "Feed", group: "Group", logFlag: log, mode: "deny", provenance: provenance}
	}
	manifest := buildManifest{feeds: []manifestFeed{row("a.example", "1", "feed"), row("b.example", "2", "feed"), row("c.example", "1", "user")}}
	result, err := build(manifest, config, func(raw string) iter.Seq2[string, error] { return lineSeq([]string{raw}) }, false, lineSeq(nil))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]blockEntry{"a.example": {log: "1", band: PRIO_FEED_BLOCK}, "b.example": {log: "2", band: PRIO_FEED_BLOCK},
		"c.example": {log: "1", band: PRIO_USER_BLOCK}} {
		if got := result.dataDB[key]; got == nil || got.log != want.log || got.band != want.band {
			t.Errorf("%s: payload %+v, want log %s and band %d", key, got, want.log, want.band)
		}
	}
}
