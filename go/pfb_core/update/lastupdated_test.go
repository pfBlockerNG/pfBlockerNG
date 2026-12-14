package update

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Scenario: issue #4708, the Last Updated List Summary of the closing report (the former pfblockerng.sh closingprocess).
// GIVEN IPv4 feeds A (changed at T2, with the server's Last-Modified), B (stamped "since" T1), E (whose every download
// fails, so it has no stamp) and a disabled C, and the DNSBL feed D, with de-duplication off
// WHEN a manual Update runs
// THEN the log lists A, B and E in the IPv4/6 summary, oldest change first, E first and marked, B marked "since", with
// A's Last-Modified and "-" where there is none; C is not listed; D is in the DNSBL summary.
func TestTheUpdateLogListsWhenEachEnabledFeedLastHadNewContent(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["policy/ip"]["dedup"] = false // the closing pass does not run: the summary prints all the same
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	group := fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)
	group["feeds"] = append(group["feeds"].([]any),
		map[string]any{"header": "C", "state": "disabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "A.txt")},
		map[string]any{"header": "E", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "missing.txt")})
	fx.reply(t)
	orig := filepath.Join(fx.db, "original")
	const t1, t2, lastMod = 1_000_000_000, 2_000_000_000, 1_900_000_000
	touch(t, filepath.Join(orig, "A_v4.orig.changed"), "2000000000")
	touch(t, filepath.Join(orig, "A_v4.orig.lastmod"), "1900000000")
	touch(t, filepath.Join(orig, "B_v4.orig.changed"), "1000000000 since")
	if err := fx.log.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	text := logText(t, fx.log)
	at := func(secs int64) string { return time.Unix(secs, 0).In(time.Local).Format("2006-01-02 15:04:05") }

	ip := section(t, text, "IPv4/6 Last Updated List Summary")
	var names []string
	for _, row := range ip {
		names = append(names, strings.Fields(row)[0])
	}
	if want := []string{"E_v4", "B_v4", "A_v4"}; !slices.Equal(names, want) {
		t.Fatalf("the IPv4/6 summary lists %q, want %q (oldest change first, the disabled C left out):\n%s", names, want, text)
	}
	for i, want := range []string{"none yet", "since " + at(t1), at(t2)} {
		if !strings.Contains(ip[i], want) {
			t.Errorf("the summary row %q lacks its last change %q", ip[i], want)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(ip[2]), at(lastMod)) || !strings.HasSuffix(strings.TrimSpace(ip[1]), "-") {
		t.Errorf("the summary rows %q, want A's Last-Modified %q and B's \"-\" last", ip, at(lastMod))
	}
	if dnsbl := section(t, text, "DNSBL Last Updated List Summary"); len(dnsbl) != 1 || strings.Fields(dnsbl[0])[0] != "D" {
		t.Errorf("the DNSBL summary = %q, want D alone", dnsbl)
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
