package feedparse

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A .star post-script has the pre-script's contract: transform(text, family) gets the feed and its family, and the rows it
// returns replace the file a shell post-script rewrites: the IP copy the empty check reads, or the DNSBL throwaway copy.
// Its failure is a post-script failure, and the IP download comes back.
func TestStarPostScriptRowsReplaceTheScriptsCopy(t *testing.T) {
	dir, work := t.TempDir(), t.TempDir()
	for name, body := range map[string]string{
		"ip_post_keep.star":    "def transform(text, family):\n    return [l for l in text.splitlines() if l.startswith(\"203.\")] + [family]\n",
		"dnsbl_post_seen.star": "def transform(text, family):\n    print(\"seen \" + family + \" \" + text.strip())\n    return []\n",
		"ip_post_fail.star":    "def transform(text, family):\n    fail(\"bad feed\")\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	orig, restore := filepath.Join(work, "feed.copy"), filepath.Join(work, "feed.copy.post")
	if err := os.WriteFile(orig, []byte("203.0.113.1\n198.51.100.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	r := PostScript{Name: "ip_post_keep.star", Dirs: []string{dir}, Header: "feed", Log: &log}.RunIP(context.Background(), orig, restore, "_v4")
	if r.Reason != "" || readText(t, orig) != "203.0.113.1\n_v4\n" {
		t.Fatalf("IP run = %+v (log %q), copy %q; want the script's rows", r, log.String(), readText(t, orig))
	}
	if err := r.Restore(); err != nil || readText(t, orig) != "203.0.113.1\n198.51.100.1\n" {
		t.Fatalf("restore = %v, copy %q; want the download back", err, readText(t, orig))
	}

	log.Reset()
	r = PostScript{Name: "ip_post_fail.star", Dirs: []string{dir}, Header: "feed", Log: &log}.RunIP(context.Background(), orig, restore, "_v6")
	if r.Reason != PreScriptExit || r.Status != 1 || !strings.Contains(log.String(), "bad feed") ||
		readText(t, orig) != "203.0.113.1\n198.51.100.1\n" {
		t.Fatalf("failing run = %+v (log %q), copy %q; want exit 1 logged and the download kept", r, log.String(), readText(t, orig))
	}

	log.Reset()
	staged := filepath.Join(work, "feed.post")
	r = PostScript{Name: "dnsbl_post_seen.star", Dirs: []string{dir}, Header: "feed", Log: &log}.RunDNSBL(context.Background(), orig, staged)
	if r.Reason != "" || !strings.Contains(log.String(), "seen dnsbl 203.0.113.1\n198.51.100.1") {
		t.Fatalf("DNSBL run = %+v, log %q; want the script run on the copy with family dnsbl", r, log.String())
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("the DNSBL copy is left: %v", err)
	}
}
