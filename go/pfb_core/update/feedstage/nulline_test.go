package feedstage

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// Scenario: a feed line that holds a NUL is dropped at normalization, and the Update says how many (owner rule, 2026-12-11).
// The download gate refuses a body with a NUL in its first MiB unless it is BOM-marked UTF-16, so the feeds below reach
// normalization through those two doors.
func TestAFeedLineHoldingANulIsDroppedAndLogged(t *testing.T) {
	filler := strings.Repeat("# filler comment line that the IP parser skips\n", (1<<20)/40)
	fillerLines := strings.Count(filler, "\n")
	cases := []struct {
		name, body, want, logLine string
	}{
		{
			name:    "BOM-marked UTF-16 with a U+0000 in one line",
			body:    utf16LEBody("198.51.100.1\n198.51.\x00100.2\n198.51.100.3\n"),
			want:    "198.51.100.1\n198.51.100.3\n",
			logLine: "\n[ feed_v4 ] dropped 1 of 3 lines holding a NUL\n",
		},
		{
			name:    "UTF-8 with a NUL line past the first MiB",
			body:    filler + "198.51.100.1\n198.51.100.\x009\n",
			want:    "198.51.100.1\n",
			logLine: fmt.Sprintf("\n[ feed_v4 ] dropped 1 of %d lines holding a NUL\n", fillerLines+2),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stage, feed, source := localStage(t)
			var log, errs strings.Builder
			stage.Log, stage.Errors = &log, &errs
			writeFile(t, source, c.body)
			if r := run(stage, feed, "none"); r.Disposition != "changed" {
				t.Fatalf("Run = %+v, want changed", r)
			}
			if got := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); got != c.want {
				t.Errorf("published %q, want %q (the NUL line dropped, not kept without its NUL)", got, c.want)
			}
			if got := strings.Count(log.String(), c.logLine); got != 1 {
				t.Errorf("the main log = %q, want %q once, got %d", log.String(), c.logLine, got)
			}
			if got := strings.Count(errs.String(), c.logLine); got != 1 {
				t.Errorf("the error log = %q, want %q once, got %d", errs.String(), c.logLine, got)
			}
		})
	}
}

// Scenario: NUL padding at the end of a download and a clean feed drop nothing and log nothing.
func TestNulPaddingAndACleanFeedLogNoDrop(t *testing.T) {
	filler := strings.Repeat("# filler comment line that the IP parser skips\n", (1<<20)/40)
	for name, body := range map[string]string{
		"end-of-file NUL padding": filler + "198.51.100.1\n" + strings.Repeat("\x00", 4096),
		"a clean feed":            "198.51.100.1\n",
	} {
		t.Run(name, func(t *testing.T) {
			stage, feed, source := localStage(t)
			var log, errs strings.Builder
			stage.Log, stage.Errors = &log, &errs
			writeFile(t, source, body)
			if r := run(stage, feed, "none"); r.Disposition != "changed" {
				t.Fatalf("Run = %+v, want changed", r)
			}
			if got := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); got != "198.51.100.1\n" {
				t.Errorf("published %q, want %q", got, "198.51.100.1\n")
			}
			if strings.Contains(log.String()+errs.String(), "holding a NUL") {
				t.Errorf("the logs = %q / %q, want no NUL drop line", log.String(), errs.String())
			}
		})
	}
}

func utf16LEBody(text string) string {
	out := []byte{0xFF, 0xFE}
	for _, r := range text {
		var pair [2]byte
		binary.LittleEndian.PutUint16(pair[:], uint16(r))
		out = append(out, pair[:]...)
	}
	return string(out)
}
