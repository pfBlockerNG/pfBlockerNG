package feedstage

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
)

// Scenario: blank lines do not let a list whose every line with content holds a NUL through. A blank line holds no NUL,
// so it is kept; the list is still refused, and its last list stays, when no line with content is left.
func TestAListWithBlankLinesWhoseEveryOtherLineHoldsANulIsRefused(t *testing.T) {
	cases := []struct{ name, text string }{
		{"UTF-16LE without a mark, opening with a blank line", units(binary.LittleEndian, 2, false, "\n203.0.113.22\n203.0.113.23\n")},
		{"UTF-32LE without a mark, opening with a blank line", units(binary.LittleEndian, 4, false, "\n203.0.113.22\n203.0.113.23\n")},
		{"UTF-8 NUL lines around a blank line", "203.0.113.22\x00\n\n203.0.113.23\x00\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stage := testStage(t)
			published := filepath.Join(stage.Paths.FeedDir, "Test_custom_v4.parsed.ip")
			if got := stage.Run(context.Background(), customFeed("203.0.113.21\n"), Change{Force: "none"}); got.Disposition != "changed" {
				t.Fatalf("the baseline run = %+v, want changed", got)
			}
			var log, errs strings.Builder
			stage.Log, stage.Errors = &log, &errs
			got := stage.Run(context.Background(), customFeed(c.text), Change{Force: "none"})
			if got.Disposition != "failed" || got.Stage != "normalize" || got.Reason != "nul_in_every_line" {
				t.Errorf("Run = %+v, want failed at normalize with nul_in_every_line", got)
			}
			if after := readFile(t, published); after != "203.0.113.21\n" {
				t.Errorf("published %q, want the last list %q to stay", after, "203.0.113.21\n")
			}
			const line = "\n[ Test_custom_v4 ] refused: every one of its 2 lines holds a NUL (for example UTF-16 without a byte-order mark); the last list stays\n"
			if n := strings.Count(log.String(), line); n != 1 {
				t.Errorf("the main log = %q, want %q once, got %d", log.String(), line, n)
			}
			if n := strings.Count(errs.String(), line); n != 1 {
				t.Errorf("the error log = %q, want %q once, got %d", errs.String(), line, n)
			}
		})
	}
}

// Scenario: a list that keeps a line with content after dropping its NUL lines is published, not refused.
func TestAListKeepingALineWithContentIsNotRefused(t *testing.T) {
	stage := testStage(t)
	var log strings.Builder
	stage.Log, stage.Errors = &log, &log
	got := stage.Run(context.Background(), customFeed("\n203.0.113.22\x00\n203.0.113.23\n"), Change{Force: "none"})
	if got.Disposition != "changed" {
		t.Fatalf("Run = %+v, want changed", got)
	}
	if published := readFile(t, filepath.Join(stage.Paths.FeedDir, "Test_custom_v4.parsed.ip")); published != "203.0.113.23\n" {
		t.Errorf("published %q, want %q", published, "203.0.113.23\n")
	}
	if want := "\n[ Test_custom_v4 ] dropped 1 of 3 lines holding a NUL\n"; strings.Count(log.String(), want) != 2 {
		t.Errorf("the logs = %q, want %q in the main and the error log", log.String(), want)
	}
}
