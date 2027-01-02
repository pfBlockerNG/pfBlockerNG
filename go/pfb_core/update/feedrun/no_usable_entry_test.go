package feedrun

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

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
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
	country           bool // the list is the country AQ
	typed             bool
	pre, post         string // bodies of shell scripts
	star              string // the body of a Starlark pre-script
	suppression, ips  bool
	regexCap          bool
	permitOnly        bool
	converters        bool // the setting Require Converter Scripts
	mode              feedparse.ParseMode
	postFailed        bool   // of a run that fails
	disposition, list string // of a run that does not fail; list is checked when it is not ""
}

var firstList = map[string]string{"ipv4": "93.184.216.1\n", "ipv6": "2606:4700::1111\n", "dnsbl": "old.example\n"}

// runEntryCase runs the good list and then the case's, and returns the second run with the published list before and after it.
func runEntryCase(t *testing.T, tc entryCase) (result Result, before, after, log string) {
	t.Helper()
	stage, _, source := localStage(t)
	stage.ReservedFilter, stage.DNSBLIP, stage.ParseMode = tc.suppression, tc.ips, tc.mode
	stage.ConverterScripts = tc.converters
	stage.RegexCap = tc.regexCap
	feed := testFeed(tc.kind, "enabled", "auto", "file://"+source)
	feed.Denies = !tc.permitOnly
	if tc.typed {
		feed.Origin, feed.Source = feedset.Typed, ""
	}
	feed.Text = firstList[tc.kind]
	if tc.country {
		stage.CountryDir = filepath.Dir(source)
		feed.Origin, feed.Ref, feed.Source, source = feedset.Country, "AQ", "", filepath.Join(stage.CountryDir, "AQ"+familySuffix(tc.kind)+".txt")
	}
	writeFile(t, source, firstList[tc.kind])
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the run of the good list = %+v, want changed", r)
	}
	published := filepath.Join(stage.Dirs["ipv4"], ListFiles(&feedset.List{Kind: feed.Kind, Stem: feed.Stem})[0])
	orig := filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig")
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
		if err := os.WriteFile(filepath.Join(stage.ScriptDirs[0], name), []byte(body), 0o755); err != nil {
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
	feed.Text = tc.text
	result = runs(stage, feed, "none")
	after = readFile(t, published)
	if result.Outcome == "failed" {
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
		{name: "a custom list of one word", typed: true, text: "nothing\n"},
		{name: "a compressed sentence", text: zipped(t, strings.Repeat("This list has been discontinued\n", 4))},
		{name: "a CSV header above rows no one reads", text: "\"first_seen\",\"target\"\n\"2026-01-01\",\"gone\"\n"},
		{name: "a word that names an array, without one", text: "Array\n"},
		{name: "a word above a bracket", text: "Error\n(\n)\n"},
		{name: "a sentence below an empty array and one more bracket", text: "Array\n(\n(\nService unavailable\n"},
		{name: "an array of the ISC API without an address", text: "Array\n(\n    [0] => Array\n        (\n            [ipv4] => gone\n        )\n\n)\n"},
		{name: "a sentence above a CSV header", text: "Service unavailable\nfirst_seen,target\n"},
		{name: "fields that are no header", text: "Service unavailable, sorry\n"},
		{name: "JSON without an entry", text: "{\"prefixes\": []}\n"},
		{name: "a script of other letters", text: "サービス停止中\n"},
		{name: "words in an unknown encoding", pre: "printf '\\304\\372\\272\\303\\n' > \"$1\"\n", text: webPage},
		{name: "a line over the limit", text: strings.Repeat("nothing ", 1<<18) + "\n"},
		{name: "a page of tags that sends the browser on", text: "<html>\n<head>\n<meta http-equiv=\"refresh\" content=\"0; url=/login\">\n</head>\n</html>\n"},
		{name: "a page with a year", text: "<html>\n<body>\n<span>© 2026 Example</span>\n</body>\n</html>\n"},
		{name: "an error with its number", text: "Error 404\n"},
		{name: "a server that names its version", text: "Service unavailable\nnginx 1.18.0\nApache 2.4\n"},
		{name: "an XML list of one message", text: "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<threatlist>\n<status>ERROR - LIST NO LONGER MAINTAINED</status>\n</threatlist>\n"},
		{name: "an API's error on one line", text: "[{\"error\":\"rate limited\"}]\n"},
		{name: "an API's message on one line", text: "[\"Service unavailable\"]\n"},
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
		entryCase{name: "a changed format: a CSV list", kind: "dnsbl",
			text: "id,name,category,score\n1,ads.example,malware,127\n2,bad.example,malware,127\n"},
		entryCase{name: "Adblock rules Core does not support only", kind: "dnsbl", text: "[Adblock Plus 2.0]\n! Title: paths\n-banner-ads.\n/ads/banner.gif?\n"},
		entryCase{name: "malformed conditional hostname", kind: "dnsbl", text: "||foo..org^$denyallow=skip.example.org\n"},
		entryCase{name: "malformed conditional regex", kind: "dnsbl", text: "/(broken/$denyallow=skip.example.org\n"},
		entryCase{name: "malformed conditional badfilter", kind: "dnsbl", text: "/(broken/$denyallow=skip.example.org,badfilter\n"},
		entryCase{name: "conditional regex over active cap", kind: "dnsbl", regexCap: true, text: strings.Repeat(strings.Repeat("a", 49)+".", 3) + strings.Repeat("a", 49) + "^$denyallow=skip.example.org\n"},
		entryCase{name: "conditional fold over DNS label cap", kind: "dnsbl", text: "/^" + strings.Repeat("a", 64) + `\.org$/$denyallow=skip.example.org` + "\n"},

		entryCase{name: "conditional start-only host over DNS label cap", kind: "dnsbl", text: "|" + strings.Repeat("a", 64) + ".org$denyallow=skip.example.org\n"},

		entryCase{name: "conditional start-only host after failed IDNA", kind: "dnsbl", text: "|" + strings.Repeat("a", 64) + "ü.org$denyallow=skip.example.org\n"},

		entryCase{name: "conditional invalid IDNA label", kind: "dnsbl", text: "abc.\u0308example.org^$denyallow=skip.example.org\n"},
		entryCase{name: "conditional exact IP regex", kind: "dnsbl", text: `/^192\.0\.2\.1$/$denyallow=skip.example.org` + "\n"},

		entryCase{name: "a CSV header above another header", kind: "dnsbl", text: "id, category, score\nname,kind\n"},
		entryCase{name: "names in fields of which none is a header", kind: "dnsbl", text: "ads.example,bad.example\n"},
		entryCase{name: "a word the failure log skips", kind: "dnsbl", mode: feedparse.ParseLenient, text: "status : down\n"},
		entryCase{name: "a zero", kind: "dnsbl", text: "0\n"},
		entryCase{name: "a post-script that fails and takes the way back", kind: "ipv4", post: ": > \"$1\"\nrm -f \"$1.post\"\nexit 1\n", text: webPage, postFailed: true},
		entryCase{name: "a changed format: names in a JSON list", kind: "dnsbl", text: "[\"ads.example\",\"bad.example\"]\n"},
		entryCase{name: "a page that names the address of its visitor", kind: "ipv4", text: "<p>Blocked</p>\n<span id=\"ip\">2606:4700::1</span>\n"},
		entryCase{name: "a page that names the address of its visitor", kind: "ipv6", text: "<p>Blocked</p>\n<span id=\"ip\">198.51.100.7</span>\n"},
		entryCase{name: "a sentence that names the address of its visitor", kind: "ipv4", text: "Your IP: 2606:4700::1\n"},
		entryCase{name: "a sentence that names the address of its visitor", kind: "ipv6", text: "Your IP: 198.51.100.7\n"},
		entryCase{name: "a post-script that fails", kind: "dnsbl", post: "exit 1\n", text: webPage, postFailed: true},
		entryCase{name: "a post-script that leaves its copy", kind: "ipv4", post: "exit 0\n", text: webPage},
		entryCase{name: "a comment that names a private address", kind: "ipv4", suppression: true, text: "; 10.0.0.1\nwhat is this\n"},
		entryCase{name: "a script that writes a sentence", kind: "ipv4", pre: "echo 'nothing found' > \"$1\"\n", text: "198.51.100.7\n"},
	)
	for _, tc := range all {
		t.Run(tc.kind+"/"+tc.name, func(t *testing.T) {
			t.Parallel()
			r, before, after, log := runEntryCase(t, tc)
			if r.Outcome != "failed" || r.Stage != "parse" || r.Reason != "no_usable_entry" || r.PostScriptFailed != tc.postFailed {
				t.Errorf("the run = %+v, want failed at parse with no_usable_entry, the post-script failed %t", r, tc.postFailed)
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
	const feodo = "################\n# Feodo Tracker #\n################\n\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n# END 0 entries\n"
	all := []entryCase{
		// Nothing in it.
		{name: "only comments and blank lines", kind: "ipv4", text: comments, disposition: "changed"},
		{name: "only comments and blank lines", kind: "ipv6", text: comments, disposition: "changed"},
		{name: "only comments and blank lines", kind: "dnsbl", text: comments, disposition: "empty", list: "[\"d\",\"old.example\"]\n"},
		{name: "a custom list of comments", kind: "ipv4", typed: true, text: comments, disposition: "changed"},
		{name: "a custom list of comments", kind: "dnsbl", typed: true, text: comments, disposition: "changed"},
		{name: "a custom list emptied", kind: "ipv4", typed: true, disposition: "changed"},
		{name: "a custom list emptied", kind: "dnsbl", typed: true, disposition: "changed"},
		{name: "compressed comments", kind: "ipv4", text: zipped(t, strings.Repeat("# nothing today\n", 8)), disposition: "changed"},
		{name: "an Adblock header and comments", kind: "dnsbl", text: "[Adblock Plus 2.0]\n! Title: x\n# y\n", disposition: "empty"},
		{name: "a CSV header", kind: "dnsbl", text: "id, category, score\n", disposition: "empty"},
		{name: "the hosts file's own names", kind: "dnsbl", text: hosts, disposition: "empty"},
		{name: "a country without networks", kind: "ipv6", country: true, text: "# Country: Antarctica (6697173)\n# ISO Code: AQ\n# Total Networks: 0\n", disposition: "changed"},
		{name: "a comment over the line limit", kind: "ipv4", text: "# " + strings.Repeat("nothing ", 1<<18) + "\n", disposition: "changed"},
		{name: "a comment over the line limit", kind: "dnsbl", text: "# " + strings.Repeat("nothing ", 1<<18) + "\n", disposition: "empty"},
		{name: "a tab header with a field like a domain", kind: "ipv4", text: "dst.ip\tlast-seen\n", disposition: "empty"},
		{name: "a comment in UTF-16", kind: "ipv4", text: "\xff\xfe#\x00 \x00x\x00\n\x00", disposition: "changed"},
		{name: "a wide blank between form feeds", kind: "ipv4", pre: "printf '\\f\\302\\240\\f\\n' > \"$1\"\n", text: webPage, disposition: "empty"},
		// The address that stands for nothing, and the other family's.
		{name: "no address", kind: "ipv4", text: "0.0.0.0\n", disposition: "empty"},
		{name: "no address", kind: "ipv6", text: "::\n", disposition: "changed"},
		{name: "no address as /32", kind: "ipv4", text: "0.0.0.0/32\n", disposition: "empty"},
		{name: "no address as /8, with a note", kind: "ipv4", text: "0.0.0.0/8 ; nothing today\n", disposition: "empty"},
		{name: "no address as /0", kind: "ipv4", text: "0.0.0.0/0\n", disposition: "empty"},
		{name: "no address behind a time", kind: "ipv4", text: "2026-12-21T08:55:52+01:00 0.0.0.0/0\n2026-12-21T08:55:52+01:00 0.0.0.0\n", disposition: "empty"},
		{name: "no IPv6 address as /128", kind: "ipv4", text: "::/128\n", disposition: "empty"},
		{name: "no IPv6 address", kind: "ipv4", text: "::\n", disposition: "empty"},
		{name: "no IPv4 address", kind: "ipv6", text: "0.0.0.0\n", disposition: "empty"},
		// A rule or a setting took every entry.
		{name: "private addresses under Suppression", kind: "ipv4", suppression: true, text: "10.0.0.1\n192.168.0.0/16\n127.0.0.1\n", disposition: "empty"},
		{name: "private ranges under Suppression", kind: "ipv4", suppression: true, text: "10.0.0.0-10.0.0.255\n", disposition: "empty"},
		{name: "private addresses under Suppression, and a line no one reads", kind: "ipv4", suppression: true, text: "what is this\n10.0.0.1\n", disposition: "empty"},
		{name: "private addresses under Suppression", kind: "ipv6", suppression: true, text: "fd00::1\nfe80::/10\n", disposition: "changed"},
		{name: "private addresses under Suppression", kind: "dnsbl", suppression: true, ips: true, text: "10.0.0.1\n||192.168.0.1^\n", disposition: "empty"},
		{name: "addresses with DNSBL IP off", kind: "dnsbl", text: "198.51.100.7\n0.0.0.0 198.51.100.8\n", disposition: "empty"},
		{name: "addresses with padded parts", kind: "dnsbl", text: "010.001.002.003\n0.0.0.0 198.051.100.007\n", disposition: "empty"},
		{name: "URLs of addresses", kind: "dnsbl", text: "http://198.51.100.7/a.exe\nhttp://198.51.100.8:8080/b\n", disposition: "empty"},
		{name: "addresses with DNSBL IP on", kind: "dnsbl", ips: true, text: "198.51.100.7\n", disposition: "empty"},
		{name: "the other family's addresses", kind: "ipv4", text: "2606:4700::1\n2606:4700::/32\n", disposition: "empty"},
		{name: "the other family's addresses", kind: "ipv6", text: "198.51.100.7\n198.51.100.0/24 ; SBL1\n", disposition: "empty"},
		{name: "the other family's addresses in a CSV", kind: "ipv4", text: "\"2606:4700::1\",\"x\"\n2606:4700::2,x\n", disposition: "empty"},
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
		{name: "one entry below a line no one reads", kind: "dnsbl", text: "what is this\nads.example\n", disposition: "changed", list: "[\"d\",\"ads.example\"]\n"},
		{name: "capped conditional row does not select Adblock", kind: "dnsbl", regexCap: true, text: "https://ads.example.org/\n" + strings.Repeat(strings.Repeat("a", 49)+".", 3) + strings.Repeat("a", 49) + "^$denyallow=skip.example.org\n", disposition: "changed", list: "[\"d\",\"ads.example.org\"]\n"},

		{name: "unused conditional row does not select Adblock on Permit", kind: "dnsbl", permitOnly: true, text: "https://ads.example.org/\nbackup.example.org\npixel.example.net^$denyallow=skip.example.net\n", disposition: "changed", list: "[\"d\",\"ads.example.org\"]\n[\"d\",\"backup.example.org\"]\n"},

		{name: "one address below a line no one reads", kind: "dnsbl", text: "what is this\n198.51.100.7\n", disposition: "empty"},
		{name: "one rule's address below a line no one reads", kind: "dnsbl", ips: true, text: "what is this\n||198.51.100.7^\n", disposition: "empty"},
		{name: "Adblock exceptions only", kind: "dnsbl", text: "! exceptions\n@@||good.example^\n", disposition: "changed", list: "[\"a\",\"@@||good.example^\"]\n"},
	}
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		all = append(all,
			entryCase{name: "a quoted CSV header between comments", kind: kind, text: feodo, disposition: "empty"},
			entryCase{name: "a tab header", kind: kind, text: "# x\nip\tlast-seen \n", disposition: "empty"},
			entryCase{name: "an empty XML list", kind: kind, text: "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<threatlist>\n\n</threatlist>", disposition: "empty"},
			entryCase{name: "an empty list of the ISC API", kind: kind, text: "Array\n(\n)\n", disposition: "empty"},
			entryCase{name: "an empty JSON list", kind: kind, text: "[]\n", disposition: "empty"},
			entryCase{name: "a comment after a wide blank", kind: kind, text: "\u00a0# nothing today\n", disposition: "empty"},
			entryCase{name: "a comment after a byte-order mark", kind: kind, pre: "printf '\\357\\273\\277; nothing\\n' > \"$1\"\n", text: webPage, disposition: "empty"})
	}
	for _, tc := range all {
		t.Run(tc.kind+"/"+tc.name, func(t *testing.T) {
			t.Parallel()
			r, _, after, _ := runEntryCase(t, tc)
			if r.Outcome != tc.disposition || r.Reason != "" || r.PostScriptFailed {
				t.Errorf("the run = %+v, want %s without a failure", r, tc.disposition)
			}
			if tc.list != "" && after != tc.list {
				t.Errorf("the list = %q, want %q", after, tc.list)
			}
		})
	}
}

// GIVEN a DNSBL feed of which strict parsing reads no line THEN the failure's text says how many the setting skipped, and is true
// of a feed that never had a list.
func TestAListThatStrictParsingSkipsNamesTheSetting(t *testing.T) {
	t.Parallel()
	stage, _, source := localStage(t)
	writeFile(t, source, "http://a.example/x/y\nhttp://b.example/x/y\nnothing\n")
	r := runs(stage, testFeed("dnsbl", "enabled", "auto", "file://"+source), "none")
	const want = "the list has no entry Core can use, and lines it cannot read: 3 (the Feed Line Parsing setting skipped 2 of them). " +
		"The feed's last list, if any, stays"
	if r.Reason != "no_usable_entry" || r.Detail != want {
		t.Errorf("the run = %+v, want no_usable_entry with the text %q", r, want)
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
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.9\n") // a check, which a first download has not, keeps validators
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the run of the good list = %+v", r)
	}
	marker := filepath.Join(stage.Dirs["ipv4"], feed.Stem+".fail")
	writeFile(t, marker, "")
	body, etag = webPage, `"page"`
	for i := range 2 {
		asked = nil
		if r := runs(stage, feed, "none"); r.Outcome != "failed" || r.Reason != "no_usable_entry" {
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
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the run of the repaired list = %+v, want changed", r)
	}
	if got := readFile(t, filepath.Join(stage.Dirs["ipv4"], "feed_v4.parsed.ip")); got != "198.51.100.2\n" {
		t.Errorf("the list = %q, want the repaired one", got)
	}
}

// GIVEN a download without a usable entry that an earlier Core stored as read, with its record, beside an older list
// WHEN its server says that it did not change THEN each run parses what is stored, and fails, until it is repaired.
func TestAPageAnEarlierCoreStoredIsFoundWithoutADownload(t *testing.T) {
	t.Parallel()
	stage, feed, _ := localStage(t)
	path := func(suffix string) string { return filepath.Join(stage.Dirs["ipv4"], feed.Stem+suffix) }
	writeFile(t, path(".orig"), webPage)
	writeFile(t, path(".parsed.ip"), "198.51.100.1\n")
	writeFile(t, path(madeFrom), digest.Bytes([]byte("as an earlier Core recorded it"))+"\n")
	for i := range 2 {
		r := stage.Run(context.Background(), &feed, Job{})
		if r.Outcome != "failed" || r.Stage != "parse" || r.Reason != "no_usable_entry" {
			t.Errorf("run %d = %+v, want failed at parse with no_usable_entry", i+1, r)
		}
	}
	if got := readFile(t, path(".parsed.ip")); got != "198.51.100.1\n" {
		t.Errorf("the list = %q, want the last one", got)
	}
	if files, err := os.ReadDir(stage.Dirs["ipv4"]); err != nil || slices.ContainsFunc(files, func(f os.DirEntry) bool { return f.IsDir() }) {
		t.Errorf("the feed folder holds %v (%v), want no run folder left", files, err)
	}
}
