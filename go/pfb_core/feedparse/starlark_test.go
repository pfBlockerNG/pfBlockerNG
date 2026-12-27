package feedparse

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// starFixture writes the .star files into a fresh list-script folder and a normalized feed beside it, and returns the
// folder, the feed and the staged path a run writes.
func starFixture(t *testing.T, feed string, files map[string]string) (dir, norm, staged string) {
	t.Helper()
	dir, work := t.TempDir(), t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	norm, staged = filepath.Join(work, "feed_v4.norm"), filepath.Join(work, "feed_v4.pre")
	if err := os.WriteFile(norm, []byte(feed), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, norm, staged
}

func runStar(t *testing.T, ctx context.Context, dir, name, norm, staged, family string) (PreScriptResult, string) {
	t.Helper()
	var log strings.Builder
	r := RunStarPreScript(ctx, filepath.Join(dir, name), []string{dir}, norm, staged, &log, family)
	return r, log.String()
}

// A .star pre-script's transform(text, family) gets the normalized feed and the list family; the rows it returns are the
// staged copy the feed is parsed from, and the feed itself is left alone.
func TestStarPreScriptRowsBecomeTheStagedFeed(t *testing.T) {
	dir, norm, staged := starFixture(t, "203.0.113.1\n# comment\n203.0.113.2\n", map[string]string{
		"ip_pre_keep.star": `
def transform(text, family):
    rows = [l for l in text.splitlines() if l and not l.startswith("#")]
    return rows + ["family=" + family]
`,
	})
	r, log := runStar(t, context.Background(), dir, "ip_pre_keep.star", norm, staged, "_v4")
	if !r.OK || r.Path != staged {
		t.Fatalf("run = %+v (log %q), want OK on the staged copy", r, log)
	}
	if got := readText(t, staged); got != "203.0.113.1\n203.0.113.2\nfamily=_v4\n" {
		t.Fatalf("staged feed = %q", got)
	}
	if got := readText(t, norm); got != "203.0.113.1\n# comment\n203.0.113.2\n" {
		t.Fatalf("the run changed the normalized feed: %q", got)
	}

	// The script sees the feed's bytes as the normalizer kept them, non-UTF-8 ones too (#3906), and its rows reach the
	// staged copy byte for byte.
	dir, norm, staged = starFixture(t, "caf\xe9.example\n\xff\xfe.example\n", map[string]string{
		"ip_pre_bytes.star": "def transform(text, family):\n    return text.splitlines()\n",
	})
	if r, log := runStar(t, context.Background(), dir, "ip_pre_bytes.star", norm, staged, "dnsbl"); !r.OK ||
		readText(t, staged) != "caf\xe9.example\n\xff\xfe.example\n" {
		t.Fatalf("non-UTF-8 feed = %+v (log %q), staged %q", r, log, readText(t, staged))
	}

	// An empty list is a valid transform: the feed is parsed as empty, as an emptied shell staged copy is.
	dir, norm, staged = starFixture(t, "203.0.113.1\n", map[string]string{"ip_pre_none.star": "def transform(text, family):\n    return []\n"})
	if r, _ := runStar(t, context.Background(), dir, "ip_pre_none.star", norm, staged, "_v4"); !r.OK || readText(t, staged) != "" {
		t.Fatalf("empty transform = %+v, staged %q", r, readText(t, staged))
	}
}

// The script gets Core's json module, and loads other .star files only by bare
// name from the list-script folders.
func TestStarPreScriptHasJSONAndLoad(t *testing.T) {
	dir, norm, staged := starFixture(t, `{"p": ["198.51.100.0/25", "203.0.113.7"]}`, map[string]string{
		"shared.star": "def prefixes(text):\n    return json.decode(text)[\"p\"]\n",
		"ip_pre_json.star": `
load("shared.star", "prefixes")

def transform(text, family):
    return prefixes(text)
`,
	})
	r, log := runStar(t, context.Background(), dir, "ip_pre_json.star", norm, staged, "_v4")
	if !r.OK {
		t.Fatalf("run = %+v, log %q", r, log)
	}
	if got := readText(t, staged); got != "198.51.100.0/25\n203.0.113.7\n" {
		t.Fatalf("staged feed = %q, want the two rows of the document", got)
	}

	// Two modules that load each other fail as a cycle instead of recursing.
	dir, norm, staged = starFixture(t, "x\n", map[string]string{
		"a.star": "load(\"b.star\", \"y\")\nx = 1\n", "b.star": "load(\"a.star\", \"x\")\ny = 1\n",
		"ip_pre_loads.star": "load(\"a.star\", \"x\")\ndef transform(text, family):\n    return []\n",
	})
	if r, log := runStar(t, context.Background(), dir, "ip_pre_loads.star", norm, staged, "_v4"); r.Reason != PreScriptExit ||
		!strings.Contains(log, "cycle") {
		t.Fatalf("load cycle = %+v, log %q; want it refused as a cycle", r, log)
	}

	for name, module := range map[string]string{"ip_pre_up.star": "../shared.star", "ip_pre_sh.star": "shared.sh"} {
		dir, norm, staged := starFixture(t, "x\n", map[string]string{
			"shared.star": "x = 1\n", "shared.sh": "x = 1\n",
			name: "load(\"" + module + "\", \"x\")\ndef transform(text, family):\n    return []\n",
		})
		if r, log := runStar(t, context.Background(), dir, name, norm, staged, "_v4"); r.OK || r.Reason != PreScriptExit ||
			!strings.Contains(log, module) {
			t.Fatalf("load(%q) = %+v, log %q; want it refused and named", module, r, log)
		}
	}
}

// csv.read_row() gives a script the fields of one row (#6138), so a damaged row costs that row alone.
func TestStarPreScriptReadsCSVRows(t *testing.T) {
	const script = "def transform(text, family):\n    return [\"|\".join(csv.read_row(line)) for line in text.split(\"\\n\")]\n"
	for row, want := range map[string]string{
		"1,https://a.example/,x":     "1|https://a.example/|x",
		`1,"https://a.example/,b",x`: "1|https://a.example/,b|x",
		`1,"say ""a""",x`:            `1|say "a"|x`,
		`1,say "a",x`:                `1|say "a"|x`,
		`1,"say \"a\" b",x`:          `1|say \"a\" b|x`,
		`1,"https://a.example/,x`:    "1|https://a.example/,x",
		"1,,":                        "1||",
		"a.example":                  "a.example",
		"#1,2":                       "#1|2",
		"1, a ,\xff\r":               "1| a |\xff",
		"":                           "",
	} {
		dir, norm, staged := starFixture(t, row+"\n2,b.example,y", map[string]string{"dnsbl_pre_csv.star": script})
		if r, log := runStar(t, context.Background(), dir, "dnsbl_pre_csv.star", norm, staged, "dnsbl"); !r.OK {
			t.Errorf("read_row(%q) = %+v (log %q)", row, r, log)
		} else if got := readText(t, staged); got != want+"\n2|b.example|y\n" {
			t.Errorf("read_row(%q) = %q, want %q and the next row whole", row, got, want)
		}
	}
}

// csv.read_row() returns a list, empty for an empty line, and refuses text of more than one line: a quote without its end would take
// in the lines after it, and a field with a line break would be two rows of the list.
func TestStarPreScriptReadsOneCSVLine(t *testing.T) {
	for name, tc := range map[string]struct{ feed, call, want, logged string }{
		"a row":                          {"a,b", "csv.read_row(text)", "[\"a\", \"b\"]\n", ""},
		"a row and its line end":         {"a,b\n", "csv.read_row(text)", "[\"a\", \"b\"]\n", ""},
		"a row and a DOS end":            {"a,b\r\n", "csv.read_row(text)", "[\"a\", \"b\"]\n", ""},
		"an empty line":                  {"", "csv.read_row(text)", "[]\n", ""},
		"an empty line's end":            {"\n", "csv.read_row(text)", "[]\n", ""},
		"two rows":                       {"a,b\nc,d\n", "csv.read_row(text)", "", "more than one line"},
		"a blank line before":            {"\na,b", "csv.read_row(text)", "", "more than one line"},
		"a blank line after":             {"a,b\n\n", "csv.read_row(text)", "", "more than one line"},
		"a quote without its end":        {"a,\"b\nc,d\n", "csv.read_row(text)", "", "more than one line"},
		"an open quote and its line end": {"a,\"b\n", "csv.read_row(text)", "[\"a\", \"b\"]\n", ""},
		"an open quote and a DOS end":    {"a,\"b\r\n", "csv.read_row(text)", "[\"a\", \"b\"]\n", ""},
		"a quoted line break":            {"a,\"b\nc\"\n", "csv.read_row(text)", "", "more than one line"},
		"not a string":                   {"a,b", "csv.read_row(1)", "", "csv.read_row:"},
	} {
		dir, norm, staged := starFixture(t, tc.feed, map[string]string{"dnsbl_pre_csv.star": "def transform(text, family):\n    return [str(" + tc.call + ")]\n"})
		r, log := runStar(t, context.Background(), dir, "dnsbl_pre_csv.star", norm, staged, "dnsbl")
		got := ""
		if r.OK {
			got = readText(t, staged)
		}
		if r.OK != (tc.logged == "") || !strings.Contains(log, tc.logged) || got != tc.want {
			t.Errorf("%s = %+v, %q (log %.300q), want %q, or the script failed saying %q", name, r, got, log, tc.want, tc.logged)
		}
	}
}

// A script that fails, returns something other than a list of strings, has no transform, or cannot be parsed fails the
// pre-script stage: the staged copy is removed, the caller stays on the normalized feed, and the log says why.
func TestStarPreScriptFailuresKeepTheNormalizedFeed(t *testing.T) {
	for name, tc := range map[string]struct{ body, logged string }{
		"fail":       {"def transform(text, family):\n    fail(\"no prefixes matched\")\n", "no prefixes matched"},
		"not a list": {"def transform(text, family):\n    return text\n", "wrong type"},
		"not text":   {"def transform(text, family):\n    return [1]\n", "wrong type"},
		"no return":  {"def transform(text, family):\n    rows = [text]\n", "wrong type"},
		"None row":   {"def transform(text, family):\n    return [None]\n", "wrong type"},
		"no func":    {"x = 1\n", "transform"},
		"syntax":     {"def transform(text, family)\n", "ip_pre_bad.star"},
		"file":       {"def transform(text, family):\n    return open(\"/etc/passwd\")\n", "open"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, norm, staged := starFixture(t, "203.0.113.1\n", map[string]string{"ip_pre_bad.star": tc.body})
			if err := os.WriteFile(staged, []byte("stale\n"), 0o644); err != nil { // a copy an earlier run left
				t.Fatal(err)
			}
			r, log := runStar(t, context.Background(), dir, "ip_pre_bad.star", norm, staged, "_v4")
			if r.OK || r.Reason != PreScriptExit || r.Status != 1 || r.Path != norm || !strings.Contains(log, tc.logged) {
				t.Fatalf("run = %+v, log %q; want a failed stage naming %q", r, log, tc.logged)
			}
			if _, err := os.Stat(staged); !os.IsNotExist(err) {
				t.Fatalf("a failed run left its staged copy: %v", err)
			}
		})
	}
}

// A script that runs past the limit is stopped as a timeout; one the caller cancels is stopped as cancelled.
func TestStarPreScriptIsStoppedAtTheLimitOrOnCancel(t *testing.T) {
	loop := "def transform(text, family):\n    n = 0\n    for i in range(1000000000):\n        n += i\n    return []\n"
	old := preScriptTimeout
	preScriptTimeout = 50 * time.Millisecond
	t.Cleanup(func() { preScriptTimeout = old })

	dir, norm, staged := starFixture(t, "x\n", map[string]string{"ip_pre_loop.star": loop})
	if r, _ := runStar(t, context.Background(), dir, "ip_pre_loop.star", norm, staged, "_v4"); r.OK || r.Reason != PreScriptTimeout {
		t.Fatalf("run past the limit = %+v, want a timeout", r)
	}

	preScriptTimeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if r, _ := runStar(t, ctx, dir, "ip_pre_loop.star", norm, staged, "_v4"); r.OK || r.Reason != PreScriptCancelled {
		t.Fatalf("cancelled run = %+v, want cancelled", r)
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A script runs in its own process (#4365), so a builtin that cannot be interrupted (a huge json.decode) is killed at the
// limit, its memory going with it, instead of holding the daemon past the limit until it returns. The document is the most
// json.decode takes (two million items; one of ten million is refused at once).
func TestStarPreScriptBuiltinIsKilledAtTheLimit(t *testing.T) {
	slow := "def transform(text, family):\n    return json.decode(\"[\" + \"1,\" * 1999999 + \"1]\")\n"
	old := preScriptTimeout
	preScriptTimeout = 30 * time.Millisecond
	t.Cleanup(func() { preScriptTimeout = old })

	dir, norm, staged := starFixture(t, "x\n", map[string]string{"ip_pre_slow.star": slow})
	start := time.Now()
	r, _ := runStar(t, context.Background(), dir, "ip_pre_slow.star", norm, staged, "_v4")
	if elapsed := time.Since(start); r.Reason != PreScriptTimeout || elapsed > time.Second {
		t.Fatalf("uninterruptible builtin = %+v after %v, want a timeout within a second", r, elapsed)
	}
}

// A list script gets no hook builtins: it has no process or network access.
func TestStarPreScriptHasNoHookBuiltins(t *testing.T) {
	for _, name := range []string{"run", "http"} {
		dir, norm, staged := starFixture(t, "x\n", map[string]string{
			"ip_pre_hook.star": "def transform(text, family):\n    " + name + "\n    return []\n",
		})
		if r, log := runStar(t, context.Background(), dir, "ip_pre_hook.star", norm, staged, "_v4"); r.OK ||
			!strings.Contains(log, "undefined: "+name) {
			t.Fatalf("%s = %+v, log %q; want it undefined", name, r, log)
		}
	}
}
