package decider

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// longRegexRows is one short regex row and rows of rules over the opt-in 200-character cap, of more than the
// 50,000-instruction ceiling per feed in all.
func longRegexRows(t *testing.T) []string {
	t.Helper()
	rows := []string{`/^short[0-9]\.example$/`}
	for i, insts := 0, 0; insts <= regexrules.REGEX_FEED_MAX_INSTS; i++ {
		rule := fmt.Sprintf(`(?:\w?){498}\x{%X}`, 0x4E00+i) + strings.Repeat("b", 190)
		p, err := regexrules.Measure(rule, false)
		if err != nil || utf8.RuneCountInString(rule) <= regexrules.REGEX_STATIC_LEN_CAP {
			t.Fatalf("Measure(%s) = %+v, %v; the test needs a served rule over the length cap", rule, p, err)
		}
		rows, insts = append(rows, "/"+rule+"/"), insts+p.Insts
	}
	return rows
}

// With the opt-in length cap on, the build serves no rule over 200 characters, so those add nothing to the feed's
// instruction ceiling at build, as at parse: a deny feed whose long rules alone are over it serves its short rule, and
// is not reported over a cap. With the cap off the same feed is over the ceiling and serves no regex rule.
func TestTheBuildCapsMeetTheOptInLengthCap(t *testing.T) {
	for _, capped := range []bool{true, false} {
		bldCaptureLog(t)
		dns, policy := coretest.Settings()
		dns["regexCap"] = capped
		settings, tables, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
		if err != nil {
			t.Fatal(err)
		}
		set := capSet("deny", longRegexRows(t))
		s, err := snapshotFromSet(set, settings, tables.userRegexDB)
		if err != nil {
			t.Fatal(err)
		}
		want := 0
		if capped {
			want = 1
		}
		if n := s.regexDB.len(); n != want {
			t.Errorf("length cap %v: the feed serves %d regex rules; want %d", capped, n, want)
		}
		if refused, _ := RegexFeedReport(set, capped); len(refused) != 1-want {
			t.Errorf("length cap %v: RegexFeedReport refuses %+v; want %d feeds", capped, refused, 1-want)
		}
	}
}

// Every pass of the feed caps measures with the length cap the settings give: the snapshot write, the build, the RAM
// gate's charge, and the reports of feeds over a cap and of heavy feeds.
func TestEveryPassOfTheFeedCapsMeasuresWithTheLengthCap(t *testing.T) {
	saved := measureFeedRegex
	t.Cleanup(func() { measureFeedRegex = saved })
	var uncapped int
	measureFeedRegex = func(pattern string, capped bool) (regexrules.Program, error) {
		if !capped {
			uncapped++
		}
		return saved(pattern, capped)
	}
	bldCaptureLog(t)
	dns, policy := coretest.Settings()
	dns["regexCap"] = true
	set := capSet("deny", manyRegexRows(10))
	if _, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), set, dns, policy); err != nil {
		t.Fatal(err)
	}
	settings, tables, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromSet(set, settings, tables.userRegexDB); err != nil {
		t.Fatal(err)
	}
	snapshotRetainedBytes(set, nil, settings.regexCap, 1<<62)
	RegexFeedReport(set, true)
	HeavyRegexFeeds(set, true)
	if uncapped != 0 {
		t.Errorf("%d rules measured without the length cap; want every pass to measure with it", uncapped)
	}
}
