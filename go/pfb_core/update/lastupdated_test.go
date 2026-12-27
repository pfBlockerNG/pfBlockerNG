package update

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Scenario: issue #4708, the Last Updated List Summary of the closing report (the former pfblockerng.sh closingprocess).
// GIVEN IPv4 feeds A (changed at T2, with the server's Last-Modified), B (stamped "since" T1), E (whose every download
// fails, so it has no copy), G (held, so never stamped since its copy was published before the stamp: the copy dates from T0
// and its stamp is no stamp) and a disabled C, and the DNSBL feed D (changed at T3, with the server's Last-Modified), with de-duplication off
// and the scheduler's zone 14 hours ahead of UTC
// WHEN a manual Update runs
// THEN the log lists E, G, B and A in the IPv4/6 summary, oldest change first, in the scheduler's zone: E "none yet", G at
// its copy's file time and marked so, B marked "since", with A's Last-Modified and "-" where there is none; C is not listed;
// D is in the DNSBL summary with its stamp and Last-Modified
// WHEN a manual Update scoped to DNSBL runs THEN its log lists both summaries all the same.
func TestTheUpdateLogListsWhenEachEnabledFeedLastHadNewContent(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["policy/ip"]["dedup"] = false // the closing pass does not run: the summary prints all the same
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	group := fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)
	group["feeds"] = append(group["feeds"].([]any),
		map[string]any{"header": "C", "state": "disabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "A.txt")},
		map[string]any{"header": "E", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "missing.txt")},
		map[string]any{"header": "G", "state": "hold", "format": "auto", "url": "file://" + filepath.Join(fx.src, "A.txt")})
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil { // G downloads once; from then on every run holds it
		t.Fatal(err)
	}
	orig, dnsbl := filepath.Join(fx.db, "original"), filepath.Join(fx.db, "dnsbl")
	const t0, t1, t2, t3, lastMod, dnsblLastMod = 500_000_000, 1_000_000_000, 2_000_000_000, 1_500_000_000, 1_900_000_000,
		1_400_000_000
	secs := func(n int64) string { return strconv.FormatInt(n, 10) }
	touch(t, filepath.Join(orig, "A_v4.orig.changed"), secs(t2))
	touch(t, filepath.Join(orig, "A_v4.orig.lastmod"), secs(lastMod))
	touch(t, filepath.Join(orig, "B_v4.orig.changed"), secs(t1)+" since")
	touch(t, filepath.Join(orig, "G_v4.orig.changed"), "-5")
	if err := os.Chtimes(filepath.Join(orig, "G_v4.orig"), time.Unix(t0, 0), time.Unix(t0, 0)); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(dnsbl, "D.orig.changed"), secs(t3))
	touch(t, filepath.Join(dnsbl, "D.orig.lastmod"), secs(dnsblLastMod))
	loop := fx.loop()
	loop.Zoneinfo = "/usr/share/zoneinfo/Pacific/Kiritimati"
	data, err := os.ReadFile(loop.Zoneinfo)
	if err != nil {
		t.Fatal(err)
	}
	zone, err := time.LoadLocationFromTZData("", data)
	if err != nil {
		t.Fatal(err)
	}
	at := func(n int64) string { return time.Unix(n, 0).In(zone).Format(time.DateTime) }

	for _, req := range []Request{manual(), {Trigger: "manual", Scope: "dnsbl", Force: "none"}} {
		if err := fx.log.Truncate(0); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.runLoop(t, loop, req); err != nil {
			t.Fatal(err)
		}
		text := logText(t, fx.log)
		ip := section(t, text, "IPv4/6 Last Updated List Summary")
		var names []string
		for _, row := range ip {
			names = append(names, strings.Fields(row)[0])
		}
		if want := []string{"E_v4", "G_v4", "B_v4", "A_v4"}; !slices.Equal(names, want) {
			t.Fatalf("%s: the IPv4/6 summary lists %q, want %q (oldest change first, the disabled C left out):\n%s", req.Scope,
				names, want, text)
		}
		for i, want := range []string{"none yet", at(t0) + " (file time)", "since " + at(t1), at(t2)} {
			if !strings.Contains(ip[i], want) {
				t.Errorf("%s: the summary row %q lacks its last change %q", req.Scope, ip[i], want)
			}
		}
		if !strings.HasSuffix(strings.TrimSpace(ip[3]), at(lastMod)) || !strings.HasSuffix(strings.TrimSpace(ip[2]), "-") {
			t.Errorf("%s: the summary rows %q, want A's Last-Modified %q and B's \"-\" last", req.Scope, ip, at(lastMod))
		}
		if d := section(t, text, "DNSBL Last Updated List Summary"); len(d) != 1 || !slices.Equal(strings.Fields(d[0]),
			append([]string{"D"}, strings.Fields(at(t3)+" "+at(dnsblLastMod))...)) {
			t.Errorf("%s: the DNSBL summary = %q, want D alone, changed %q, Last-Modified %q", req.Scope, d, at(t3),
				at(dnsblLastMod))
		}
	}
	if _, err := os.Stat(filepath.Join(orig, "E_v4.orig.changed")); err == nil {
		t.Errorf("E, whose download failed, has a stamp")
	}
}

// section is the rows of the log section headed head: the lines after its heading and its column titles, up to the first
// blank line.
func section(t *testing.T, text, head string) []string {
	t.Helper()
	_, after, ok := strings.Cut(text, head)
	if !ok {
		t.Fatalf("the log has no %q:\n%s", head, text)
	}
	lines := strings.Split(after, "\n")[2:] // the rest of the heading line, then the column titles
	end := slices.Index(lines, "")
	if end < 0 {
		end = len(lines)
	}
	return lines[:end]
}

// Scenario: issue #4708, a stamp and a server date left behind by a copy that is gone (a cleanup that removed the copy but not
// its other files).
// GIVEN a feed folder holding F.orig.changed and F.orig.lastmod but no F.orig
// WHEN the summary lists F THEN F reads "none yet" and "-": neither describes a copy.
func TestAStampWithoutItsCopyReadsNoneYet(t *testing.T) {
	dir := t.TempDir()
	touch(t, filepath.Join(dir, "F.orig.changed"), "2000000000")
	touch(t, filepath.Join(dir, "F.orig.lastmod"), "1900000000")
	rows := section(t, lastUpdatedSummary("IPv4/6", dir, []summaryFeed{{"F", "F"}}, time.UTC)+"\n", "IPv4/6 Last Updated List Summary")
	if len(rows) != 1 || !slices.Equal(strings.Fields(rows[0]), []string{"F", "none", "yet", "-"}) {
		t.Errorf("the summary of a stamp and a server date without their copy = %q, want F, none yet and -", rows)
	}
}
