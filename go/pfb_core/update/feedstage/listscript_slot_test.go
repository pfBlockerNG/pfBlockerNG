package feedstage

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// listScriptSource is a one-entry download for a feed of kind.
var listScriptSource = map[string]string{"ipv4": "198.51.100.1\n", "ipv6": "2001:db8::1\n", "dnsbl": "example.test\n"}

// Scenario: Core runs a group's stored list script only when it is a name the Groups
// editor's picker offers for the feed's kind and slot, <ip|dnsbl>_<pre|post>_*.{sh,py,star}, ip for IPv4 and IPv6.
// Given one list-script folder holding a script for every kind and slot plus a package file, when a feed names one as
// its pre- or post-script, then only a name of its own kind and slot runs. Any other pre-script fails the feed, which gets
// no list; any other post-script is skipped, and the feed is parsed without it. Either way the log names it. A stored name
// that carries a folder is never a picker name, even when its base is one (as on 4.0), and the slot must be followed by "_".
func TestAListScriptRunsOnlyFromItsOwnKindAndSlot(t *testing.T) {
	names := []string{"ip_pre_t.sh", "ip_pre_t.py", "ip_pre_.sh", "ip_post_t.sh", "dnsbl_pre_t.sh", "dnsbl_post_t.sh",
		"pfblockerng.sh", "ip_pre_t.txt", "ip_prefoo.sh"}
	for _, tc := range []struct {
		kind, slot, name string
		runs             bool
	}{
		{"ipv4", "pre", "ip_pre_t.sh", true},
		{"ipv6", "pre", "ip_pre_t.py", true},
		{"ipv4", "pre", "ip_pre_.sh", true},
		{"ipv4", "post", "ip_post_t.sh", true},
		{"ipv6", "post", "ip_post_t.sh", true},
		{"dnsbl", "pre", "dnsbl_pre_t.sh", true},
		{"dnsbl", "post", "dnsbl_post_t.sh", true},
		{"ipv4", "pre", "ip_post_t.sh", false},
		{"ipv4", "post", "ip_pre_t.sh", false},
		{"ipv4", "pre", "dnsbl_pre_t.sh", false},
		{"ipv6", "post", "dnsbl_post_t.sh", false},
		{"dnsbl", "pre", "ip_pre_t.sh", false},
		{"dnsbl", "post", "ip_post_t.sh", false},
		{"dnsbl", "pre", "dnsbl_post_t.sh", false},
		{"ipv4", "pre", "pfblockerng.sh", false},
		{"dnsbl", "post", "pfblockerng.sh", false},
		{"ipv4", "pre", "ip_pre_t.txt", false},
		{"ipv4", "pre", "ip_prefoo.sh", false},
		{"ipv4", "pre", "../ip_pre_t.sh", false},
		{"ipv4", "pre", "ip_pre_t/../ip_pre_t.sh", false},
		{"dnsbl", "post", "sub/dnsbl_post_t.sh", false},
	} {
		t.Run(tc.kind+"/"+tc.slot+"/"+tc.name, func(t *testing.T) {
			stage, _, source := localStage(t)
			marks := t.TempDir()
			for _, name := range names {
				body := "#!/bin/sh\n: > '" + filepath.Join(marks, name) + "'\n"
				if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], name), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			var log strings.Builder
			stage.Log = &log
			writeFile(t, source, listScriptSource[tc.kind])
			feed := testFeed(tc.kind, "enabled", "auto", "file://"+source)
			if tc.slot == "pre" {
				feed.PreScript = tc.name
			} else {
				feed.PostScript = tc.name
			}

			got := stage.Run(context.Background(), feed, Change{Force: "download"})
			want, line := "changed", "; skipping"
			if tc.slot == "pre" && !tc.runs {
				want, line = "failed", "; the last list stays"
			}
			if got.Disposition != want || got.PreScriptFailed != (want == "failed") || got.PostScriptFailed {
				t.Fatalf("the run = %+v, want the feed %s", got, want)
			}
			if _, err := os.Stat(filepath.Join(stage.Paths.FeedDir, ListFiles(tc.kind, feed.Name)[0])); (err == nil) != (want == "changed") {
				t.Fatalf("the feed has a list = %t, want %t", err == nil, want == "changed")
			}
			if _, err := os.Stat(filepath.Join(marks, filepath.Base(tc.name))); (err == nil) != tc.runs {
				t.Fatalf("%s as a %s %s-script: ran = %t, want %t", tc.name, tc.kind, tc.slot, err == nil, tc.runs)
			}
			refused := "'" + tc.name + "' is not a list script of this group type and slot, or its file no longer exists" + line
			if strings.Contains(log.String(), refused) == tc.runs {
				t.Fatalf("%s as a %s %s-script: log has the line = %t, want %t; log:\n%s", tc.name, tc.kind, tc.slot,
					!tc.runs, tc.runs, log.String())
			}
		})
	}
}

// A Starlark list script follows the same name rule: an IPv4 feed runs ip_pre_*.star as its pre-script, and an
// ip_post_*.star named in the pre slot fails the feed.
func TestAStarlarkListScriptRunsOnlyFromItsOwnSlot(t *testing.T) {
	for name, want := range map[string]string{"ip_pre_t.star": "changed", "ip_post_t.star": "failed"} {
		t.Run(name, func(t *testing.T) {
			stage, feed, source := localStage(t)
			transform := "def transform(text, family):\n    return [\"203.0.113.88\"]\n"
			if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], name), []byte(transform), 0o644); err != nil {
				t.Fatal(err)
			}
			writeFile(t, source, "198.51.100.1\n")
			feed.PreScript = name
			if got := stage.Run(context.Background(), feed, Change{Force: "download"}); got.Disposition != want {
				t.Fatalf("%s as an IPv4 pre-script: the run = %+v, want %s", name, got, want)
			}
			if want == "failed" {
				return
			}
			if data := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); data != "203.0.113.88\n" {
				t.Fatalf("parsed = %q, want the script's row", data)
			}
		})
	}
}

// WHEN a feed names a pre-script that Core does not have, an administrator's (#4381) or one pfBlockerNG ships (#5692), THEN the
// feed fails at its script and its last list and download stay: the raw download would list what the script leaves out, such as
// every AWS region. "0" is the stored form of None, not a missing script.
func TestAFeedWhosePreScriptIsMissingKeepsItsLastList(t *testing.T) {
	for _, tc := range []struct {
		kind, name string
		fails      bool
	}{
		{"ipv4", "ip_pre_pfB_Gone.star", true},
		{"dnsbl", "dnsbl_pre_pfB_Gone.star", true},
		{"ipv4", "ip_pre_gone.star", true},
		{"ipv6", "ip_pre_gone.sh", true},
		{"dnsbl", "dnsbl_pre_gone.py", true},
		{"ipv4", "0", false},
	} {
		t.Run(tc.kind+"/"+tc.name, func(t *testing.T) {
			stage, _, source := localStage(t)
			feed := testFeed(tc.kind, "enabled", "auto", "file://"+source)
			first, both, parsed := "198.51.100.1\n", "198.51.100.1\n203.0.113.5\n", ListFiles(tc.kind, feed.Name)[0]
			switch tc.kind {
			case "ipv6":
				first, both = "2001:db8::1\n", "2001:db8::1\n2001:db8:1::5\n"
			case "dnsbl":
				first, both = "a.example\n", "a.example\nb.example\n"
			}
			writeFile(t, source, first)
			if got := stage.Run(context.Background(), feed, Change{Force: "download"}); got.Disposition != "changed" {
				t.Fatalf("the first run = %+v, want the feed parsed", got)
			}
			before := readFile(t, filepath.Join(stage.Paths.FeedDir, parsed))
			var log strings.Builder
			stage.Log = &log
			writeFile(t, source, both)
			feed.PreScript = tc.name
			got := stage.Run(context.Background(), feed, Change{Force: "download"})
			list := readFile(t, filepath.Join(stage.Paths.FeedDir, parsed))
			if tc.fails && (got.Disposition != "failed" || got.Stage != "script" || got.Reason != "script_failed" || !got.PreScriptFailed ||
				list != before || readFile(t, filepath.Join(stage.Paths.FeedDir, feed.Name+".orig")) != first ||
				!strings.Contains(log.String(), "'"+tc.name+"'")) {
				t.Errorf("the run = %+v, list %q, log %q; want it failed with the last list kept and the script named", got, list, &log)
			}
			if !tc.fails && (got.Disposition != "changed" || list == before) {
				t.Errorf("the run = %+v, list %q; want the download parsed", got, list)
			}
		})
	}
}

// Scenario: the Update names each slot whose stored list-script name is refused, so that it can tell the user once.
// Given one list-script folder holding ip_pre_ok.sh, when a feed's stored names are checked, then a set name that is not a
// picker name of its kind and slot, or that no folder holds, is refused; an accepted name, "" and "0" are not.
func TestRefusedListScriptsNamesEachRefusedSlot(t *testing.T) {
	stage := testStage(t)
	stage.Paths.ScriptDirs = []string{t.TempDir()}
	if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], "ip_pre_ok.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		kind, pre, post string
		want            []string
	}{
		{"ipv4", "ip_pre_ok.sh", "", nil},
		{"ipv6", "0", "0", nil},
		{"ipv4", "pfblockerng.sh", "ip_pre_ok.sh", []string{"pre", "post"}},
		{"ipv4", "ip_pre_gone.sh", "", []string{"pre"}},
		{"dnsbl", "ip_pre_ok.sh", "", []string{"pre"}},
	} {
		feed := testFeed(tc.kind, "enabled", "auto", "file:///x")
		feed.PreScript, feed.PostScript = tc.pre, tc.post
		if got := stage.RefusedListScripts(feed); !slices.Equal(got, tc.want) {
			t.Errorf("%s pre %q post %q: refused %q, want %q", tc.kind, tc.pre, tc.post, got, tc.want)
		}
	}
}

// A feed of a kind that is not ipv4, ipv6 or dnsbl has no list script the Groups editor offers: WHEN its stored name has
// the IP shape THEN it is refused, not read as an IP group's script.
func TestAListScriptOfAnUnknownKindIsRefused(t *testing.T) {
	for _, kind := range []string{"", "bogus", "ip"} {
		if listScriptName("ip_pre_t.sh", kind, "pre") {
			t.Errorf("kind %q: ip_pre_t.sh accepted", kind)
		}
	}
	for _, kind := range []string{"ipv4", "ipv6"} {
		if !listScriptName("ip_pre_t.sh", kind, "pre") {
			t.Errorf("kind %q: ip_pre_t.sh refused", kind)
		}
	}
}
