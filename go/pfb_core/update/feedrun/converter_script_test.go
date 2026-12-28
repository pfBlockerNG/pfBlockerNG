package feedrun

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// listPage is a web page that names one address and one domain on lines of their own: the parsers take both for a list.
const listPage = "<!DOCTYPE html>\n<html>\n<body>\n198.51.100.7\n2001:db8::7\nads.example\n</body>\n</html>\n"

// GIVEN a feed with a list, and the setting on
// WHEN its next download is no plain text and no pre-script runs
// THEN the run fails before its parse with converter_script_needed, says so in the log, and the last list and download stay.
func TestAFeedThatIsNoPlainTextNeedsAConverterScript(t *testing.T) {
	t.Parallel()
	cases := []entryCase{
		{name: "a web page", text: listPage},
		{name: "a compressed web page", text: zipped(t, listPage)},
		{name: "a JSON document in a ZIP archive", text: zipArchive(t, "{\"n\": 1, \"prefixes\": [\n\"198.51.100.7\", \"2001:db8::7\",\n\"ads.example\"\n]}\n")},
		{name: "a web page in UTF-16", text: "\xff\xfe" + strings.Join(strings.Split(listPage, ""), "\x00") + "\x00"},
		{name: "an XML document", text: "<?xml version=\"1.0\"?>\n<list>\n198.51.100.7\n2001:db8::7\nads.example\n</list>\n"},
		{name: "a JSON document", text: "{\"prefixes\": [\n\"198.51.100.7\",\n\"2001:db8::7\",\n\"ads.example\"\n]}\n"},
		{name: "a web page without an entry", text: webPage},
		{name: "a web page with a post-script only", text: listPage, post: "exit 0\n"},
	}
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		for _, tc := range cases {
			tc.kind, tc.converters = kind, true
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				r, before, after, log := runEntryCase(t, tc)
				if r.Outcome != "failed" || r.Stage != "parse" || r.Reason != "converter_script_needed" {
					t.Errorf("the run = %+v, want failed at parse with converter_script_needed", r)
				}
				if after != before {
					t.Errorf("the list = %q, want the last one %q", after, before)
				}
				if !strings.Contains(r.Detail, "Pre-process Script") || !strings.Contains(r.Detail, "Feeds page") || strings.Count(log, r.Detail) != 1 {
					t.Errorf("the text %q, the log %q: want the text to name the Pre-process Script and the Feeds page, and the log to have it once", r.Detail, log)
				}
			})
		}
	}
}

// GIVEN a DNSBL feed with a list, whatever the setting is
// WHEN its next download is CSV in a format that has a shipped pre-script, and none is selected (issue #6138)
// THEN the run fails before its parse and names that script, and the last list and download stay.
func TestAKnownCSVListNeedsItsShippedScript(t *testing.T) {
	t.Parallel()
	const otx = "Indicator type,Indicator,Description\ndomain,ads.example,x\n"
	for _, tc := range []struct{ name, text, script string }{
		{"PhishTank", "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n1,http://ads.example/,http://d.example/1,t,yes,t,yes,Other\n", "dnsbl_pre_pfB_PhishTank.star"},
		{"Bambenek, compressed", zipped(t, "## a banner\nads.example,Domain used by X,2026-12-25,http://osint.bambenekconsulting.com/manual/cl.txt\n"), "dnsbl_pre_pfB_Bambenek.star"},
		{"OTX", otx, "dnsbl_pre_pfB_AlienVault_OTX.star"},
		{"ET IQRisk", "domain, category, score\nads.example,1,99\n", "dnsbl_pre_pfB_ET_IQRisk.star"},
	} {
		for _, on := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/%t", tc.name, on), func(t *testing.T) {
				t.Parallel()
				r, before, after, log := runEntryCase(t, entryCase{kind: "dnsbl", text: tc.text, converters: on})
				if r.Outcome != "failed" || r.Stage != "parse" || r.Reason != "converter_script_needed" || r.NotPlainText != "csv" || r.NeedsScript != tc.script {
					t.Errorf("the run = %+v, want failed at parse with converter_script_needed, csv and %s", r, tc.script)
				}
				if after != before {
					t.Errorf("the list = %q, want the last one %q", after, before)
				}
				if !strings.Contains(r.Detail, tc.script) || !strings.Contains(r.Detail, "Pre-process Script") || strings.Count(log, r.Detail) != 1 {
					t.Errorf("the text %q, the log %q: want the text to name the script and the setting, and the log to have it once", r.Detail, log)
				}
			})
		}
	}
	// What the administrator typed is no download, an IP list has no such script, and a selected script decides for itself.
	for name, tc := range map[string]entryCase{
		"typed":  {kind: "dnsbl", typed: true},
		"IP":     {kind: "ipv4"},
		"script": {kind: "dnsbl", pre: "printf 'new.example\\n' > \"$1\"\n"},
	} {
		tc.text = otx
		if r, _, _, _ := runEntryCase(t, tc); r.Reason == "converter_script_needed" {
			t.Errorf("%s: the run = %+v, want no converter_script_needed", name, r)
		}
	}
}

// GIVEN a feed with a list
// WHEN the setting is off, a pre-script runs, the text is the administrator's own, or the download is a list in lines
// THEN the run goes on to its parse as without the setting.
func TestAFeedThatNeedsNoConverterScriptIsParsed(t *testing.T) {
	t.Parallel()
	for _, tc := range []entryCase{
		{name: "a web page with the setting off", kind: "ipv4", text: listPage, list: "198.51.100.7\n"},
		{name: "a web page with the setting off", kind: "dnsbl", text: listPage, list: "[\"d\",\"ads.example\"]\n"},
		{name: "a web page its script reads", kind: "ipv4", converters: true, text: listPage, pre: "echo 198.51.100.9 > \"$1\"\n", list: "198.51.100.9\n"},
		{name: "a web page its script reads", kind: "dnsbl", converters: true, text: listPage, list: "[\"d\",\"bad.example\"]\n",
			star: "def transform(text, family):\n    return [\"bad.example\"]\n"},
		{name: "a web page its script leaves as it is", kind: "ipv4", converters: true, text: listPage, pre: "exit 0\n", list: "198.51.100.7\n"},
		{name: "a custom list", kind: "ipv4", converters: true, typed: true, text: "[\n\"198.51.100.7\"\n]\n", list: "198.51.100.7\n"},
		{name: "the text of the ISC API", kind: "ipv4", converters: true, list: "93.184.218.1\n",
			text: "Array\n(\n    [0] => Array\n        (\n            [ipv4] => 93.184.218.1\n            [date] => 2022-02-21\n            [lastseen] => 2026-12-20\n        )\n\n)\n"},
		{name: "lines of JSON", kind: "ipv4", converters: true, list: "198.51.100.0/24\n",
			text: "{\"cidr\":\"198.51.100.0/24\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\",\"records\":1}\n"},
		{name: "an Adblock list that hides elements", kind: "dnsbl", converters: true, list: "[\"a\",\"||ads.example^\"]\n",
			text: "[Adblock Plus 2.0]\n! <html>\n##div\n||ads.example^\n"},
	} {
		t.Run(tc.kind+"/"+tc.name, func(t *testing.T) {
			t.Parallel()
			r, before, after, _ := runEntryCase(t, tc)
			if r.Outcome != "changed" || r.Reason != "" || after == before {
				t.Errorf("the run = %+v with the list %q, want changed from %q", r, after, before)
			}
			if tc.kind == "ipv4" && after != tc.list || !strings.Contains(after, strings.TrimSpace(tc.list)) {
				t.Errorf("the list = %q, want %q", after, tc.list)
			}
		})
	}
}

// zipArchive is a ZIP archive of one member that holds text.
func zipArchive(t *testing.T, text string) string {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	member, err := w.Create("list.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// GIVEN an ISC threat list as the Feeds page stores it: the path and query of the catalog's URL, here on a test server, and the format Auto
// WHEN it is downloaded, with the setting on
// THEN its addresses are the list, and no line of the API's text is a parse error. The URL picks the parser's form here: a
// local copy whose name has an extension takes the other one, which counts each record's header line.
func TestAnISCThreatListHasNoParseError(t *testing.T) {
	t.Parallel()
	var text strings.Builder
	text.WriteString("Array\n(\n")
	for i := range 3 {
		fmt.Fprintf(&text, "    [%d] => Array\n        (\n            [ipv4] => 93.184.218.%d\n            [date] => 2022-02-21\n"+
			"            [lastseen] => 2026-12-20\n        )\n\n", i, i+1)
	}
	text.WriteString(")\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/api/threatlist/torexit?text" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(text.String()))
	}))
	defer server.Close()
	stage := testStage(t)
	stage.ConverterScripts = true
	var records strings.Builder
	stage.ParseErrors = map[string]io.Writer{"ipv4": &records}
	r := runs(stage, testFeed("ipv4", "enabled", "auto", server.URL+"/api/threatlist/torexit?text"), "none")
	if r.Outcome != "changed" || records.Len() != 0 {
		t.Errorf("the run = %+v with the records %q, want 3 entries and no parse error", r, records.String())
	}
}

// GIVEN a feed whose list came from a web page while the setting was off
// WHEN the setting is turned on and off again, and its source has not changed
// THEN each run follows the setting on the stored download, and the list stays throughout; a script that is gone fails it first.
func TestTheSettingTakesEffectOnAStoredDownload(t *testing.T) {
	t.Parallel()
	stage, _, source := localStage(t)
	feed := testFeed("ipv4", "enabled", "auto", "file://"+source)
	writeFile(t, source, listPage)
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the first run = %+v, want changed", r)
	}
	if err := os.Remove(source); err != nil { // nothing can be downloaded from here on
		t.Fatal(err)
	}
	saved := func(force string) Result { return runs(stage, feed, force) }
	check := func(when string, r Result, disposition, reason string) {
		t.Helper()
		if r.Outcome != disposition || r.Reason != reason {
			t.Errorf("%s: the run = %+v, want %s %s", when, r, disposition, reason)
		}
		if got := readFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".parsed.ip")); got != "198.51.100.7\n" {
			t.Errorf("%s: the list = %q, want the first one", when, got)
		}
	}
	check("off", saved("saved"), "unchanged", "")
	stage.ConverterScripts = true
	check("turned on", saved("saved"), "failed", "converter_script_needed")
	check("a Reload", saved("parse"), "failed", "converter_script_needed")
	feed.PreScript = "ip_pre_gone.sh"
	check("with a script that is gone", saved("saved"), "failed", "script_failed")
	stage.ConverterScripts, feed.PreScript = false, ""
	check("turned off", saved("saved"), "unchanged", "")
}
