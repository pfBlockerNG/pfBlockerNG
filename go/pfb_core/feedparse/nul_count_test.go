package feedparse

import (
	"os"
	"path/filepath"
	"testing"
)

// The drop report counts every dropped line, a NUL-only line between real lines included, of every line read but the
// end-of-file padding; a rebuild that drops nothing reports zeros.
func TestNormalizeFileCountsTheLinesItDroppedForANul(t *testing.T) {
	cases := []struct {
		name, input, want string
		dropped, lines    int64
	}{
		{"blank, NUL-only and NUL lines, then padding", "a\n\n\x00\nb\x00\nc\n\x00\x00", "a\n\nc\n", 2, 5},
		{"only padding after the content", "a\nb\n\x00\r\n\x00", "a\nb\n\n", 0, 0},
		{"no NUL", "a\n\nb\n", "a\n\nb\n", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "feed.orig"), []byte(c.input), 0o600); err != nil {
				t.Fatal(err)
			}
			res := NormalizeFile(dir, "feed")
			if !res.Normalized || res.DroppedNUL != c.dropped || res.Lines != c.lines {
				t.Errorf("NormalizeFile = %+v, want Normalized with DroppedNUL %d of Lines %d", res, c.dropped, c.lines)
			}
			if got, err := os.ReadFile(res.Path); err != nil || string(got) != c.want {
				t.Errorf("the .norm = %q (%v), want %q", got, err, c.want)
			}
		})
	}
}
