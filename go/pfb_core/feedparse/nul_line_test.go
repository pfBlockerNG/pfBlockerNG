package feedparse

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nulLineCases: a feed line that holds a NUL is dropped whole, never kept with the NUL stripped (owner rule, 2026-12-11).
// An end-of-file tail of lines that hold only NUL and CR is padding: it normalizes as it always did, to empty lines.
var nulLineCases = []struct {
	name, input, want string
}{
	{"a NUL inside a line drops the line", "a.example\nb\x00.example\nc.example\n", "a.example\nc.example\n"},
	{"a NUL just before LF drops the line", "a.example\ndropped.example\x00\nc.example\n", "a.example\nc.example\n"},
	{"a NUL just before CRLF drops the line", "a.example\r\ndropped.example\x00\r\nc.example\r\n", "a.example\nc.example\n"},
	{"a NUL inside trailing blanks drops the line", "a.example \x00 \nb.example\n", "b.example\n"},
	{"an unterminated last line ending in NUL is dropped", "a.example\ndropped.example\x00", "a.example\n"},
	{"an unterminated last line ending in NUL then CR is dropped", "a.example\ndropped.example\x00\r", "a.example\n"},
	{"a NUL-only line before real lines is dropped", "a.example\n\x00\x00\nb.example\n", "a.example\nb.example\n"},
	{"a NUL line first, then a real line, then padding", "\x00x.example\nreal.example\n\x00\x00", "real.example\n"},
	{"a NUL among other controls drops the line", "a\x00b\x07c\nkeep.example\n", "keep.example\n"},
	{"end-of-file NUL padding is not content", "a.example\nb.example\n\x00\x00\x00\x00", "a.example\nb.example\n"},
	{"end-of-file padding of NUL, CR and LF keeps its empty lines", "a.example\n\x00\r\n\x00\x00\n\x00", "a.example\n\n\n"},
	{"a file of only NUL padding stays empty lines", "\x00\n\x00\x00\n", "\n\n"},
	{"a feed without a NUL is unchanged", "a.example\t \n\nb.example\r\n", "a.example\n\nb.example\n"},
	{"a line longer than the stream buffer with a NUL at its end is dropped whole",
		strings.Repeat("a", 70000) + "\x00\nkeep.example\n", "keep.example\n"},
	{"a line longer than the stream buffer with a NUL at its start is dropped whole",
		"\x00" + strings.Repeat("a", 140000) + "\nkeep.example\n", "keep.example\n"},
	{"a NUL line after a long kept line leaves the long line whole",
		strings.Repeat("b", 70000) + "\ndropped\x00.example\nkeep.example\n", strings.Repeat("b", 70000) + "\nkeep.example\n"},
}

func utf16LE(text string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, r := range text {
		var pair [2]byte
		binary.LittleEndian.PutUint16(pair[:], uint16(r))
		out = append(out, pair[:]...)
	}
	return out
}

func TestNormalizeDropsALineHoldingANul(t *testing.T) {
	for _, c := range nulLineCases {
		t.Run(c.name, func(t *testing.T) {
			if got := Normalize([]byte(c.input)); string(got) != c.want {
				t.Errorf("Normalize(%s)\n%s", visible(c.input), lineDiff([]byte(c.want), got))
			}
		})
	}
}

func TestNormalizeStreamDropsALineHoldingANul(t *testing.T) {
	out, err := os.Create(filepath.Join(t.TempDir(), "feed.norm"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, c := range nulLineCases {
		for _, maxRead := range []int{0, 1, 7, 64<<10 - 1} {
			if got := normalizeReviewStream(t, out, []byte(c.input), maxRead); string(got) != c.want {
				t.Errorf("%s, reader chunk %d: normalizeStream(%s)\n%s", c.name, maxRead, visible(c.input),
					lineDiff([]byte(c.want), got))
			}
		}
	}
}

// A BOM-marked UTF-16 feed is decoded first: a U+0000 unit is a NUL in the line it decodes into.
func TestNormalizeDropsADecodedUTF16LineHoldingANul(t *testing.T) {
	input := utf16LE("a.example\nb\x00.example\nc.example\n")
	const want = "a.example\nc.example\n"
	if got := Normalize(input); string(got) != want {
		t.Errorf("Normalize(UTF-16LE)\n%s", lineDiff([]byte(want), got))
	}
	out, err := os.Create(filepath.Join(t.TempDir(), "feed.norm"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, maxRead := range []int{0, 1, 3} {
		if got := normalizeReviewStream(t, out, input, maxRead); !bytes.Equal(got, []byte(want)) {
			t.Errorf("reader chunk %d: normalizeStream(UTF-16LE)\n%s", maxRead, lineDiff([]byte(want), got))
		}
	}
}

// The cached .norm that NormalizeFile writes holds no line that held a NUL.
func TestNormalizeFileWritesNoLineThatHeldANul(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "feed.orig"), []byte("a.example\nb\x00.example\nc.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := NormalizeFile(dir, "feed")
	if !res.Normalized || res.Path != filepath.Join(dir, "feed.norm") {
		t.Fatalf("NormalizeFile = %+v, want the .norm", res)
	}
	got, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "a.example\nc.example\n"; string(got) != want {
		t.Errorf("the .norm\n%s", lineDiff([]byte(want), got))
	}
}
