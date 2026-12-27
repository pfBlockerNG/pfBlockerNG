package feedrun

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Scenario: the text of a custom list changes over the digests of an earlier download.
// Given a custom list whose download stands with an xxh128 digest and a legacy MD5 digest beside it, when its text
// changes, then both digests are gone with the new text: neither describes the bytes the download now holds.
func TestAChangedCustomTextDropsEveryDigest(t *testing.T) {
	stage := testStage(t)
	dir := stage.Dirs["ipv4"]
	orig := filepath.Join(dir, "Test_custom_v4.orig")
	writeFile(t, orig, "203.0.113.1\n")
	writeFile(t, orig+".xxhash128", "0123456789abcdef0123456789abcdef")
	writeFile(t, orig+".md5", "0123456789abcdef0123456789abcdef")
	got := stage.Run(context.Background(), typedList("203.0.113.21\n"), Job{})
	if got.Outcome != "changed" {
		t.Fatalf("the run = %+v, want the new text published", got)
	}
	if body := readFile(t, orig); body != "203.0.113.21\n" {
		t.Errorf("the download is %q, want the new text", body)
	}
	for _, suffix := range []string{".xxhash128", ".md5"} {
		if _, err := os.Lstat(orig + suffix); !os.IsNotExist(err) {
			t.Errorf("the digest %s stands beside the new text (%v)", filepath.Base(orig+suffix), err)
		}
	}
}
