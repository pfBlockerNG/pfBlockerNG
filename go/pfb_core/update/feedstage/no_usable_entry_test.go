package feedstage

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
)

// webPage is a web page of a blog program whose data a script can read, and no parser can: it names no bare address or domain.
const webPage = `<!DOCTYPE html>
<html lang="en">
<head>
<title>Example, Inc. | Sign in</title>
<style>
/* <![CDATA[ */
@media print { a { color: black } }
#main { margin: 0 }
/* ]]> */
</style>
</head>
<body>
// not a comment, but read as one
<p>The list has moved. Please <a href="https://provider.example/login?next=list">sign in</a>.</p>
<li>bad[.]example</li>
<li>198-51-100-7</li>
</body>
</html>
`

// entryCase is a feed whose last list came from a good download, and the download of the run under test.
type entryCase struct {
	name, kind, text  string
	format            string // auto when empty
	custom            bool
	pre, post         string // bodies of shell scripts
	star              string // the body of a Starlark pre-script
	suppression, ips  bool
	disposition, list string // of a run that does not fail; list is checked when it is not ""
}

var firstList = map[string]string{"ipv4": "93.184.216.1\n", "ipv6": "2606:4700::1111\n", "dnsbl": "old.example\n"}

// runEntryCase runs the good list and then the case's, and returns the second run with the published list before and after it.
func runEntryCase(t *testing.T, tc entryCase) (result Result, before, after, log string) {
	t.Helper()
	stage, _, source := localStage(t)
	stage.Config.Suppression, stage.Config.DNSBLIP = tc.suppression, tc.ips
	feed := testFeed(tc.kind, "enabled", "auto", "file://"+source)
	feed.Custom, feed.CustomText = tc.custom, firstList[tc.kind]
	if tc.format == "geoip" {
		stage.Paths.GeoIPDir = filepath.Dir(source)
		feed.Format, feed.Source, source = "geoip", "AQ", filepath.Join(stage.Paths.GeoIPDir, "AQ"+familySuffix(tc.kind)+".txt")
	}
	writeFile(t, source, firstList[tc.kind])
	if r := run(stage, feed, "none"); r.Disposition != "changed" {
		t.Fatalf("the run of the good list = %+v, want changed", r)
	}
	published := filepath.Join(stage.Paths.FeedDir, ListFiles(feed.Kind, feed.Name)[0])
	orig := filepath.Join(stage.Paths.FeedDir, feed.Name+".orig")
	before, download := readFile(t, published), readFile(t, orig)

	group := "ip"
	if tc.kind == "dnsbl" {
		group = "dnsbl"
	}
	for name, body := range map[string]string{"pre_test.sh": tc.pre, "post_test.sh": tc.post, "pre_test.star": tc.star} {
		if body == "" {
			continue
		}
		name = group + "_" + name
		if strings.HasSuffix(name, ".sh") {
			body = "#!/bin/sh\n" + body
		}
		if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(name, "_post_") {
			feed.PostScript = name
		} else {
			feed.PreScript = name
		}
	}
	var lines strings.Builder
	stage.Log = &lines
	writeFile(t, source, tc.text)
	feed.CustomText = tc.text
	result = run(stage, feed, "none")
	after = readFile(t, published)
	if result.Disposition == "failed" {
		if got := readFile(t, orig); got != download {
			t.Errorf("the failed run left the download %q, want the last good one %q", got, download)
		}
	}
	return result, before, after, lines.String()
}

func zipped(t *testing.T, text string) string {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// GIVEN a feed with a list
// WHEN its next download has lines with content and no parser reads an entry from any
// THEN the run fails at its parse with no_usable_entry, says so in the log, and the last list and the last download stay.
func TestADownloadWithContentAndNoUsableEntryFails(t *testing.T) {
	t.Parallel()
	cases := []entryCase{
		{name: "a sentence about the list", text: "This list has been discontinued\n"},
		{name: "a sentence", text: "Rate limit exceeded\n"},
		{name: "an answer of an API", text: `{"error":"not found","code":7,"data":[]}` + "\n"},
		{name: "a web page", text: webPage},
		{name: "a sentence under comments", text: "# My list\n\n; updated daily\nService unavailable\n"},
		{name: "a custom list of one word", custom: true, text: "nothing\n"},
		{name: "a compressed sentence", text: zipped(t, strings.Repeat("This list has been discontinued\n", 4))},
		{name: "a web page its script leaves as it is", pre: "exit 0\n", text: webPage},
	}
	var all []entryCase
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		for _, tc := range cases {
			tc.kind = kind
			all = append(all, tc)
		}
	}
	all = append(all,
		entryCase{name: "a changed format: addresses as numbers in JSON", kind: "ipv4", text: "{\"ip\":3325256711}\n{\"ip\":3325256712}\n"},
		entryCase{name: "a changed format: addresses without their last part", kind: "ipv4", text: "198.51.100\n198.51.101\n"},
		entryCase{name: "a changed format: addresses in expanded words", kind: "ipv6", text: "2001-0db8-0000-0000\n2001-0db8-0000-0001\n"},
		entryCase{name: "a changed format: names without dots", kind: "dnsbl", text: "ads/example\nbad/example\n"},
		entryCase{name: "a changed format: a known CSV with other columns", kind: "dnsbl",
			text: "domain, category, score\n1,ads.example,malware,127\n2,bad.example,malware,127\n"},
		entryCase{name: "Adblock rules Core does not support only", kind: "dnsbl", text: "[Adblock Plus 2.0]\n! Title: paths\n-banner-ads.\n/ads/banner.gif?\n"},
		entryCase{name: "a post-script that leaves its copy", kind: "ipv4", post: "exit 0\n", text: webPage},
		entryCase{name: "a script that writes a sentence", kind: "ipv4", pre: "echo 'nothing found' > \"$1\"\n", text: "198.51.100.7\n"},
	)
	for _, tc := range all {
		t.Run(tc.kind+"/"+tc.name, func(t *testing.T) {
			t.Parallel()
			r, before, after, log := runEntryCase(t, tc)
			if r.Disposition != "failed" || r.Stage != "parse" || r.Reason != "no_usable_entry" {
				t.Errorf("the run = %+v, want failed at parse with no_usable_entry", r)
			}
			if after != before {
				t.Errorf("the list = %q, want the last one %q", after, before)
			}
			if r.Detail == "" || strings.Count(log, r.Detail) != 1 {
				t.Errorf("the log = %q, want the failure's text %q once", log, r.Detail)
			}
		})
	}
}

// GIVEN a feed with a list
// WHEN nothing is wrong with a download that gives no entry, or a script or a rule of the administrator is why
// THEN the run does not fail.
func TestAListWithoutAnEntryForAReasonDoesNotFail(t *testing.T) {
	t.Parallel()
	const comments = "# a\n  # b\n! c\n// d\n; e\n\n \t\n"
	const hosts = "127.0.0.1 localhost\n::1 ip6-localhost ip6-loopback\n255.255.255.255 broadcasthost\n"
	all := []entryCase{
		// Nothing in it.
		{name: "only comments and blank lines", kind: "ipv4", text: comments, disposition: "changed"},
		{name: "only comments and blank lines", kind: "ipv6", text: comments, disposition: "changed"},
		{name: "only comments and blank lines", kind: "dnsbl", text: comments, disposition: "empty", list: "[\"d\",\"old.example\"]\n"},
		{name: "a custom list of comments", kind: "ipv4", custom: true, text: comments, disposition: "empty"},
		{name: "a custom list of comments", kind: "dnsbl", custom: true, text: comments, disposition: "empty"},
		{name: "a custom list emptied", kind: "ipv4", custom: true, disposition: "empty"},
		{name: "a custom list emptied", kind: "dnsbl", custom: true, disposition: "empty"},
		{name: "compressed comments", kind: "ipv4", text: zipped(t, strings.Repeat("# nothing today\n", 8)), disposition: "changed"},
		{name: "an Adblock header and comments", kind: "dnsbl", text: "[Adblock Plus 2.0]\n! Title: x\n# y\n", disposition: "empty"},
		{name: "a CSV header", kind: "dnsbl", text: "domain, category, score\n", disposition: "empty"},
		{name: "the hosts file's own names", kind: "dnsbl", text: hosts, disposition: "empty"},
		{name: "a country without networks", kind: "ipv6", format: "geoip", text: "# Country: Antarctica (6697173)\n# ISO Code: AQ\n# Total Networks: 0\n", disposition: "changed"},
		// A rule or a setting took every entry.
		{name: "private addresses under Suppression", kind: "ipv4", suppression: true, text: "10.0.0.1\n192.168.0.0/16\n127.0.0.1\n", disposition: "empty"},
		{name: "private ranges under Suppression", kind: "ipv4", suppression: true, text: "10.0.0.0-10.0.0.255\n", disposition: "empty"},
		{name: "private addresses under Suppression, and a line no one reads", kind: "ipv4", suppression: true, text: "what is this\n10.0.0.1\n", disposition: "empty"},
		{name: "private addresses under Suppression", kind: "ipv6", suppression: true, text: "fd00::1\nfe80::/10\n", disposition: "changed"},
		{name: "private addresses under Suppression", kind: "dnsbl", suppression: true, ips: true, text: "10.0.0.1\n||192.168.0.1^\n", disposition: "empty"},
		{name: "addresses with DNSBL IP off", kind: "dnsbl", text: "198.51.100.7\n0.0.0.0 198.51.100.8\n", disposition: "empty"},
		{name: "addresses with DNSBL IP on", kind: "dnsbl", ips: true, text: "198.51.100.7\n", disposition: "empty"},
		{name: "the other family's addresses", kind: "ipv4", text: "2606:4700::1\n2606:4700::/32\n", disposition: "empty"},
		{name: "the other family's addresses", kind: "ipv6", text: "198.51.100.7\n198.51.100.0/24 ; SBL1\n", disposition: "empty"},
		// A script returned nothing.
		{name: "a pre-script that returns nothing", kind: "ipv4", pre: ": > \"$1\"\n", text: webPage, disposition: "empty"},
		{name: "a pre-script that returns a comment", kind: "ipv4", pre: "echo '# nothing' > \"$1\"\n", text: webPage, disposition: "changed"},
		{name: "a pre-script that returns nothing", kind: "dnsbl", pre: ": > \"$1\"\n", text: webPage, disposition: "empty"},
		{name: "a Starlark script that returns nothing", kind: "dnsbl", star: "def transform(text, family):\n    return []\n", text: webPage, disposition: "empty"},
		{name: "a post-script that empties its copy", kind: "ipv4", post: ": > \"$1\"\n", text: webPage, disposition: "empty"},
		{name: "a post-script that removes its copy", kind: "ipv4", post: "rm \"$1\"\n", text: webPage, disposition: "empty"},
		// There is an entry.
		{name: "a script that reads the page", kind: "ipv4", text: webPage, disposition: "changed", list: "198.51.100.7\n",
			star: "def transform(text, family):\n    return [l[4:-5].replace(\"-\", \".\") for l in text.splitlines() if l.startswith(\"<li>198\")]\n"},
		{name: "a script that reads the page", kind: "dnsbl", text: webPage, disposition: "changed", list: "[\"d\",\"bad.example\"]\n",
			star: "def transform(text, family):\n    return [l[4:-5].replace(\"[.]\", \".\") for l in text.splitlines() if l.startswith(\"<li>bad\")]\n"},
		{name: "one entry among lines no one reads", kind: "ipv4", text: "what is this\n198.51.100.7\nnor this\n", disposition: "changed", list: "198.51.100.7\n"},
		{name: "Adblock exceptions only", kind: "dnsbl", text: "! exceptions\n@@||good.example^\n", disposition: "changed", list: "[\"a\",\"@@||good.example^\"]\n"},
	}
	for _, tc := range all {
		t.Run(tc.kind+"/"+tc.name, func(t *testing.T) {
			t.Parallel()
			r, _, after, _ := runEntryCase(t, tc)
			if r.Disposition != tc.disposition || r.Reason != "" || r.PreScriptFailed || r.PostScriptFailed {
				t.Errorf("the run = %+v, want %s without a failure", r, tc.disposition)
			}
			if tc.list != "" && after != tc.list {
				t.Errorf("the list = %q, want %q", after, tc.list)
			}
		})
	}
}

// GIVEN a feed whose server answers with a page in place of the list
// WHEN later runs ask again THEN each asks with the validator of the last good list, never with the page's, so that the page
// fails again while it stands and the repaired list is taken; the fail marker of an earlier failed download is gone, as for any
// download that arrived.
func TestAFeedWithoutAUsableEntryIsAskedForAgainAndTakenOnceRepaired(t *testing.T) {
	t.Parallel()
	body, etag := "198.51.100.1\n", `"good"`
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Header.Get("If-None-Match"))
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", server.URL+"/feed.txt")
	writeFile(t, filepath.Join(stage.Paths.FeedDir, feed.Name+".orig"), "198.51.100.9\n") // a check, which a first download has not, keeps validators
	if r := run(stage, feed, "none"); r.Disposition != "changed" {
		t.Fatalf("the run of the good list = %+v", r)
	}
	marker := filepath.Join(stage.Paths.FeedDir, feed.Name+".fail")
	writeFile(t, marker, "")
	body, etag = webPage, `"page"`
	for i := range 2 {
		asked = nil
		if r := run(stage, feed, "none"); r.Disposition != "failed" || r.Reason != "no_usable_entry" {
			t.Fatalf("run %d of the page = %+v, want failed with no_usable_entry", i+1, r)
		}
		if len(asked) != 1 || asked[0] != `"good"` {
			t.Errorf("run %d of the page asked with %q, want one request with the good list's validator", i+1, asked)
		}
		if regularExists(marker) {
			t.Errorf("run %d of the page left a fail marker", i+1)
		}
	}
	body, etag = "198.51.100.2\n", `"repaired"`
	if r := run(stage, feed, "none"); r.Disposition != "changed" {
		t.Fatalf("the run of the repaired list = %+v, want changed", r)
	}
	if got := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); got != "198.51.100.2\n" {
		t.Errorf("the list = %q, want the repaired one", got)
	}
}

// GIVEN a download without a usable entry that an earlier Core stored as read, with its record, beside an older list
// WHEN its server says that it did not change THEN each run parses what is stored, and fails, until it is repaired.
func TestAPageAnEarlierCoreStoredIsFoundWithoutADownload(t *testing.T) {
	t.Parallel()
	stage, feed, _ := localStage(t)
	path := func(suffix string) string { return filepath.Join(stage.Paths.FeedDir, feed.Name+suffix) }
	writeFile(t, path(".orig"), webPage)
	writeFile(t, path(".parsed.ip"), "198.51.100.1\n")
	earlier := digest.Bytes([]byte(digest.Bytes([]byte(webPage)) + "\n" + stage.parseSettings(feed)))
	writeFile(t, path(".parsed.src."+digest.XXH128), earlier)
	for i := range 2 {
		r := stage.Run(context.Background(), feed, Change{Verdict: VerdictUnchanged, Force: "none"})
		if r.Disposition != "failed" || r.Stage != "parse" || r.Reason != "no_usable_entry" {
			t.Errorf("run %d = %+v, want failed at parse with no_usable_entry", i+1, r)
		}
	}
	if got := readFile(t, path(".parsed.ip")); got != "198.51.100.1\n" {
		t.Errorf("the list = %q, want the last one", got)
	}
	if files, err := os.ReadDir(stage.Paths.FeedDir); err != nil || slices.ContainsFunc(files, func(f os.DirEntry) bool { return f.IsDir() }) {
		t.Errorf("the feed folder holds %v (%v), want no run folder left", files, err)
	}
}
