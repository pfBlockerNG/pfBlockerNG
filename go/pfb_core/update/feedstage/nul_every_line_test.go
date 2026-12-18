package feedstage

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
)

// units is text as UTF-16 or UTF-32 code units, behind the byte-order mark when mark is set.
func units(order binary.AppendByteOrder, width int, mark bool, text string) string {
	var out []byte
	if mark {
		text = "\uFEFF" + text
	}
	for _, r := range text {
		if width == 2 {
			out = order.AppendUint16(out, uint16(r))
		} else {
			out = order.AppendUint32(out, uint32(r))
		}
	}
	return string(out)
}

func customFeed(text string) Feed {
	return Feed{ID: "custom:ipv4:Test", Kind: "ipv4", Name: "Test_custom_v4", State: "enabled", Format: "auto", Custom: true,
		CustomText: text}
}

// Scenario: a list whose every line holds a NUL is refused, never published empty. Without a byte-order mark its
// encoding is not guessed (no charset detection), so the run fails at normalization, the last list stays, and the main
// and error logs name the feed and say that every line holds a NUL.
// Given a published custom list, when the list becomes text whose every line holds a NUL, then the run fails and the list
// published before stays.
func TestAListWhoseEveryLineHoldsANulIsRefusedAndKeepsItsLastList(t *testing.T) {
	const lines = "203.0.113.22\n203.0.113.23\n"
	cases := []struct{ name, text string }{
		{"UTF-16LE without a mark", units(binary.LittleEndian, 2, false, lines)},
		{"UTF-16BE without a mark", units(binary.BigEndian, 2, false, lines)},
		{"UTF-32LE without a mark", units(binary.LittleEndian, 4, false, lines)},
		{"UTF-32BE without a mark", units(binary.BigEndian, 4, false, lines)},
		{"NULs in no unit pattern", "203.0.113.22\x00\x01\n\x00\x00203.0.113.23\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stage := testStage(t)
			published := filepath.Join(stage.Paths.FeedDir, "Test_custom_v4.parsed.ip")
			if got := stage.Run(context.Background(), customFeed("203.0.113.21\n"), Change{Force: "none"}); got.Disposition != "changed" {
				t.Fatalf("the baseline run = %+v, want changed", got)
			}
			if before := readFile(t, published); before != "203.0.113.21\n" {
				t.Fatalf("the baseline published %q", before)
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
			if strings.Contains(log.String()+errs.String(), "dropped") {
				t.Errorf("the logs = %q / %q, want the refusal, not a drop count", log.String(), errs.String())
			}
		})
	}
}
