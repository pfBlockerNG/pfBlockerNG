package feedparse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/starscript"
)

// shippedScripts is a folder with the list scripts of the feeds bundle the package ships (#5692), as Core's built-in one.
func shippedScripts(t *testing.T) string {
	t.Helper()
	bundle := feedbundle.Newest(t.Logf, "../../../src/usr/local/pkg/pfblockerng/core/share/feeds.bundle")
	if bundle == nil {
		t.Fatal("the package ships no valid feeds bundle")
	}
	dir := t.TempDir()
	for name, content := range bundle.Scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// runShippedStar runs the shipped pre-script name on a copy of feed and returns the result, the staged rows and the log.
func runShippedStar(t *testing.T, name, feed, family string) (PreScriptResult, string, string) {
	shipped := shippedScripts(t)
	t.Helper()
	work := t.TempDir()
	norm, staged := filepath.Join(work, "feed"+family+".norm"), filepath.Join(work, "feed"+family+".pre")
	if err := os.WriteFile(norm, []byte(feed), 0o644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	r := RunStarPreScript(context.Background(), filepath.Join(shipped, name), []string{shipped, t.TempDir()}, norm, staged, &log, family)
	rows := ""
	if r.OK {
		rows = readText(t, staged)
	}
	return r, rows, log.String()
}

// Each AWS region pre-script keeps exactly its region's prefixes of ip-ranges.json (the fixture has one /24 and one /48 per
// region): IPv4 from "prefixes", IPv6 from "ipv6_prefixes". US is "us-", so it takes the us-gov- regions too.
func TestAWSRegionScriptsSelectTheirRegions(t *testing.T) {
	shipped := shippedScripts(t)
	data, err := os.ReadFile("testdata/aws-ip-ranges.json")
	if err != nil {
		t.Fatal(err)
	}
	v4 := func(n ...int) (rows string) {
		for _, i := range n {
			rows += "10." + strconv.Itoa(i) + ".0.0/24\n"
		}
		return rows
	}
	v6 := func(n ...int) (rows string) {
		for _, i := range n {
			rows += "2001:db8:" + strconv.Itoa(i) + "::/48\n"
		}
		return rows
	}
	all := make([]int, 0, 21)
	for i := 10; i <= 30; i++ {
		all = append(all, i)
	}
	for _, tc := range []struct{ script, family, want string }{
		{"ip_pre_pfB_AWS_AF.star", "_v4", v4(10)},
		{"ip_pre_pfB_AWS_ALL_REGIONS.star", "_v4", v4(all...)},
		{"ip_pre_pfB_AWS_AP.star", "_v4", v4(11, 12, 13, 14)},
		{"ip_pre_pfB_AWS_AP_EAST.star", "_v4", v4(11)},
		{"ip_pre_pfB_AWS_AP_NORTHEAST.star", "_v4", v4(12)},
		{"ip_pre_pfB_AWS_AP_SOUTH.star", "_v4", v4(13)},
		{"ip_pre_pfB_AWS_AP_SOUTHEAST.star", "_v4", v4(14)},
		{"ip_pre_pfB_AWS_CA.star", "_v4", v4(15)},
		{"ip_pre_pfB_AWS_CN.star", "_v4", v4(16, 17)},
		{"ip_pre_pfB_AWS_CN_NORTH.star", "_v4", v4(16)},
		{"ip_pre_pfB_AWS_CN_NORTHWEST.star", "_v4", v4(17)},
		{"ip_pre_pfB_AWS_EU.star", "_v4", v4(18, 19, 20, 21)},
		{"ip_pre_pfB_AWS_EU_CENTRAL.star", "_v4", v4(18)},
		{"ip_pre_pfB_AWS_EU_NORTH.star", "_v4", v4(19)},
		{"ip_pre_pfB_AWS_EU_SOUTH.star", "_v4", v4(20)},
		{"ip_pre_pfB_AWS_EU_WEST.star", "_v4", v4(21)},
		{"ip_pre_pfB_AWS_IL.star", "_v4", v4(22)},
		{"ip_pre_pfB_AWS_ME.star", "_v4", v4(23, 24)},
		{"ip_pre_pfB_AWS_ME_CENTRAL.star", "_v4", v4(23)},
		{"ip_pre_pfB_AWS_ME_SOUTH.star", "_v4", v4(24)},
		{"ip_pre_pfB_AWS_SA.star", "_v4", v4(25)},
		{"ip_pre_pfB_AWS_US.star", "_v4", v4(26, 27, 28, 29)},
		{"ip_pre_pfB_AWS_US_EAST.star", "_v4", v4(26)},
		{"ip_pre_pfB_AWS_US_GOV.star", "_v4", v4(28, 29)},
		{"ip_pre_pfB_AWS_US_WEST.star", "_v4", v4(27)},
		{"ip_pre_pfB_AWS_ALL_REGIONS.star", "_v6", v6(all...)},
		{"ip_pre_pfB_AWS_EU.star", "_v6", v6(18, 19, 20, 21)},
		{"ip_pre_pfB_AWS_US.star", "_v6", v6(26, 27, 28, 29)},
		{"ip_pre_pfB_AWS_US_GOV.star", "_v6", v6(28, 29)},
		{"ip_pre_pfB_AWS_AP_SOUTH.star", "_v6", v6(13)},
		{"ip_pre_pfB_AWS_AP_SOUTHEAST.star", "_v6", v6(14)},
	} {
		r, rows, log := runShippedStar(t, tc.script, string(data), tc.family)
		if !r.OK || rows != tc.want {
			t.Errorf("%s %s = %+v rows %q (log %q), want %q", tc.script, tc.family, r, rows, log, tc.want)
		}
	}

	// Every shipped region script is in the table above.
	names, _ := filepath.Glob(filepath.Join(shipped, "ip_pre_pfB_AWS_*.star"))
	if len(names) != 25 {
		t.Fatalf("shipped AWS region scripts = %d, want 25", len(names))
	}
}

// An IPv4 prefix AWS lists for several services is kept once and the rows come out sorted by byte order, as the IPv6 ones
// do (#1079). The rows are not merged: a prefix that covers the others must not absorb them before they are checked.
func TestAWSRegionScriptsDedupBothFamiliesWithoutMerging(t *testing.T) {
	feed := `{"prefixes": [
	  {"ip_prefix": "10.0.1.0/25", "region": "eu-west-1"}, {"ip_prefix": "10.0.1.128/25", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}, {"ip_prefix": "10.0.1.0/25", "region": "eu-west-1"}],
	 "ipv6_prefixes": [
	  {"ipv6_prefix": "2001:db8:14::/48", "region": "eu-west-1"}, {"ipv6_prefix": "2001:db8:13::/48", "region": "eu-west-1"},
	  {"ipv6_prefix": "2001:db8:13::/48", "region": "eu-west-1"}]}`
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v4"); !r.OK ||
		rows != "10.0.1.0/24\n10.0.1.0/25\n10.0.1.128/25\n" {
		t.Errorf("v4 = %+v rows %q (log %q), want each prefix once, sorted, not merged", r, rows, log)
	}
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v6"); !r.OK ||
		rows != "2001:db8:13::/48\n2001:db8:14::/48\n" {
		t.Errorf("v6 = %+v rows %q (log %q), want each prefix once, sorted", r, rows, log)
	}
}

// A wide prefix in the document does not take the others with it: every valid prefix of the region is published.
func TestAWSRegionScriptsKeepEveryPrefixNextToAWideOne(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}, {"ip_prefix": "0.0.0.0/0", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.2.0/24", "region": "eu-west-1"}], "ipv6_prefixes": []}`
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v4"); !r.OK ||
		rows != "0.0.0.0/0\n10.0.1.0/24\n10.0.2.0/24\n" {
		t.Fatalf("v4 = %+v rows %q (log %q), want all three prefixes", r, rows, log)
	}
}

// A row that is not an IPv4 prefix is dropped before anything is merged or sorted, and the log says how many went: the
// others are published as they are.
func TestAWSRegionScriptsDropRowsThatAreNotIPv4PrefixesAndCountThem(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}, {"ip_prefix": "10.0.2.0/33", "region": "eu-west-1"},
	  {"ip_prefix": "300.0.0.0/24", "region": "eu-west-1"}, {"ip_prefix": "not-a-prefix", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.3.0/24x", "region": "eu-west-1"}, {"ip_prefix": "10.0.4.0", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.5.0/24", "region": "eu-west-1"}, {"ip_prefix": "10.0.1/24", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.1.0.0/24", "region": "eu-west-1"}, {"ip_prefix": "0010.0.1.0/24", "region": "eu-west-1"},
	  {"ip_prefix": null, "region": "eu-west-1"}, {"ip_prefix": 123, "region": "eu-west-1"}], "ipv6_prefixes": []}`
	r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v4")
	if !r.OK || rows != "10.0.1.0/24\n10.0.5.0/24\n" {
		t.Fatalf("v4 = %+v rows %q (log %q), want the two valid prefixes", r, rows, log)
	}
	if !strings.Contains(log, "dropped 10 ") {
		t.Errorf("log %q does not count the 10 dropped rows", log)
	}
}

// A prefixes array nested far deeper than ip-ranges.json ever is refused by json.decode before it is parsed.
func TestAWSRegionScriptsRefuseADocumentNestedTooDeep(t *testing.T) {
	feed := `{"prefixes": ` + strings.Repeat("[", 20000) + strings.Repeat("]", 20000) + `, "ipv6_prefixes": []}`
	r, _, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v4")
	if r.OK || r.Reason != PreScriptExit || !strings.Contains(log, "nested deeper than 100 levels") {
		t.Fatalf("deep document = %+v (log %q), want the stage failed, the document nested too deep", r, log)
	}
}

// json.decode counts only structure: a long run of brackets inside a string is text, and the limit is 100 levels.
func TestStarJSONDecodeBoundsNestingNotText(t *testing.T) {
	script := "def transform(text, family):\n    json.decode(text)\n    return [\"ok\"]\n"
	for name, tc := range map[string]struct {
		doc string
		ok  bool
	}{
		"100 levels":                        {strings.Repeat("[", 100) + strings.Repeat("]", 100), true},
		"101 levels":                        {strings.Repeat("[", 101) + strings.Repeat("]", 101), false},
		"brackets in a string":              {`{"a": "` + strings.Repeat("[", 500) + `\"` + strings.Repeat("{", 500) + `"}`, true},
		"100 levels of objects":             {strings.Repeat(`{"a":`, 100) + "1" + strings.Repeat("}", 100), true},
		"101 levels of objects":             {strings.Repeat(`{"a":`, 101) + "1" + strings.Repeat("}", 101), false},
		"many shallow containers":           {"[" + strings.Repeat("{},", 150) + "[]]", true},
		"escaped backslash ends string":     {`["\\\\", ` + strings.Repeat("[", 101) + strings.Repeat("]", 101) + `]`, false},
		"unmatched closers do not buy room": {strings.Repeat("]", 200) + strings.Repeat("[", 101) + strings.Repeat("]", 101), false},
		"escaped quote ends no string":      {`["` + strings.Repeat(`\"`, 3) + `", ` + strings.Repeat("[", 101) + strings.Repeat("]", 101) + `]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir, norm, staged := starFixture(t, tc.doc, map[string]string{"ip_pre_json.star": script})
			r, log := runStar(t, context.Background(), dir, "ip_pre_json.star", norm, staged, "_v4")
			if r.OK != tc.ok || (!tc.ok && !strings.Contains(log, "nested deeper than")) {
				t.Fatalf("run = %+v (log %q), want ok=%v", r, log, tc.ok)
			}
		})
	}
}

// json.decode takes its argument as upstream's does: the call is refused for a keyword the same way at any depth.
func TestStarJSONDecodeRefusesAKeywordAtAnyDepth(t *testing.T) {
	script := "def transform(text, family):\n    json.decode(x=text)\n    return [\"ok\"]\n"
	for name, doc := range map[string]string{"shallow": "[1]", "deep": strings.Repeat("[", 101) + strings.Repeat("]", 101)} {
		t.Run(name, func(t *testing.T) {
			dir, norm, staged := starFixture(t, doc, map[string]string{"ip_pre_json.star": script})
			r, log := runStar(t, context.Background(), dir, "ip_pre_json.star", norm, staged, "_v4")
			if r.OK || !strings.Contains(log, "unexpected keyword argument") || strings.Contains(log, "nested deeper") {
				t.Fatalf("run = %+v (log %q), want the keyword refused as upstream does", r, log)
			}
		})
	}
}

// A script that recurses without bound (json.encode of a value 200,000 levels deep, which costs a kilobyte a level)
// stops at the child's own stack bound, fails the stage and keeps the last feed, instead of growing until the host kills
// something.
func TestTheChildStopsARunawayRecursionAtItsOwnStackBound(t *testing.T) {
	script := "def transform(text, family):\n    x = []\n    for i in range(200000):\n        x = [x]\n    return [json.encode(x)]\n"
	dir, norm, staged := starFixture(t, "1.2.3.4\n", map[string]string{"ip_pre_deep.star": script})
	r, log := runStar(t, context.Background(), dir, "ip_pre_deep.star", norm, staged, "_v4")
	if r.OK || r.Reason != PreScriptExit {
		t.Fatalf("run = %+v (log %.300q), want the stage failed", r, log)
	}
	if !strings.Contains(log, "stack exceeds 67108864-byte limit") {
		t.Errorf("the run did not stop at the child's own 64 MiB stack bound: %.300q", log)
	}
	if _, err := os.Stat(staged); err == nil {
		t.Errorf("a staged feed was written")
	}
}

// A feed of far more entries than ip-ranges.json (64 MiB, some 600,000 entries) is under json.decode's counts, and the
// document it builds (about 600 MB) is bounded by the child's memory ceiling: under a ceiling of 256 MiB the child is
// stopped, the stage fails and no feed is staged.
func TestAWSRegionScriptsStopADocumentOfFarMoreEntriesThanTheRealOneAtTheMemoryCeiling(t *testing.T) {
	shipped := shippedScripts(t)
	var b strings.Builder
	b.WriteString(`{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "af-south-1"}`)
	for i := 0; b.Len() < 64<<20; i++ {
		b.WriteString(`, {"ip_prefix": "192.0.2.0/24", "region": "xx-other-1", "network_border_group": "xx-other-1", "service": "AMAZON"}`)
	}
	b.WriteString(`], "ipv6_prefixes": []}`)
	work := t.TempDir()
	in, out := filepath.Join(work, "in"), filepath.Join(work, "out")
	if err := os.WriteFile(in, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal([]string{"_v4"})
	status, rss, log := childRunRequest(t, starscript.Request{Script: filepath.Join(shipped, "ip_pre_pfB_AWS_AF.star"),
		Dirs: []string{shipped, t.TempDir()}, Call: "transform", Args: args, Input: in, Output: out, MemoryLimit: 256 << 20})
	if status == 0 || !strings.Contains(log, "memory ceiling of 268435456") {
		t.Fatalf("64 MiB feed = status %d, peak %d MiB (log %.300q), want the child stopped at its memory ceiling", status, rss>>10, log)
	}
	if _, err := os.Stat(out); err == nil {
		t.Errorf("a feed was staged")
	}
}

// A download that is not ip-ranges.json, or has no prefix for the region, fails the stage: the list keeps its last feed.
func TestAWSRegionScriptsFailOnBadOrUnmatchedFeeds(t *testing.T) {
	for name, feed := range map[string]string{
		"malformed": "not-json{",
		"truncated": `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "af-south-1"}`,
		"unmatched": `{"prefixes": [{"ip_prefix": "10.0.0.0/24", "region": "us-east-1"}], "ipv6_prefixes": []}`,
	} {
		r, _, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v4")
		if r.OK || r.Reason != PreScriptExit {
			t.Errorf("%s feed = %+v (log %q), want the stage failed", name, r, log)
		}
		if name == "unmatched" && !strings.Contains(log, "no prefixes matched") {
			t.Errorf("unmatched feed log %q does not say no prefixes matched", log)
		}
	}
}

// An entry of "prefixes" or "ipv6_prefixes" that is not an object is not an AWS ip-ranges.json entry: the whole document is
// refused, so the stage fails and the list keeps its last feed, even when the other entries hold good prefixes of the region.
func TestAWSRegionScriptsFailOnAnEntryThatIsNotAnObject(t *testing.T) {
	for name, entry := range map[string]string{
		"string": `"10.0.2.0/24"`,
		"number": `7`,
		"null":   `null`,
		"list":   `["af-south-1", "10.0.2.0/24"]`,
	} {
		for _, family := range []string{"_v4", "_v6"} {
			feed := `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "af-south-1"}, ` + entry + `], ` +
				`"ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/48", "region": "af-south-1"}, ` + entry + `]}`
			if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, family); r.OK || r.Reason != PreScriptExit {
				t.Errorf("%s entry (%s) = %+v rows %q (log %q), want the stage failed", name, family, r, rows, log)
			}
		}
	}
}

// Region rows whose prefixes all fail the check leave nothing: as the shell script's empty-output check
// did, that fails the stage instead of publishing an empty list.
func TestAWSRegionScriptsFailWhenNoPrefixPassesTheCheck(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "not-a-prefix", "region": "af-south-1"}], "ipv6_prefixes": []}`
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v4"); r.OK || r.Reason != PreScriptExit ||
		!strings.Contains(log, "no prefixes matched") {
		t.Fatalf("unparseable prefixes = %+v rows %q (log %q), want the stage failed", r, rows, log)
	}
}

// A built-in's load() resolves in the built-in folder first: an admin's same-named aws_region_prefixes.star never replaces it.
func TestABuiltinLoadWinsOverAnAdminScriptOfTheSameName(t *testing.T) {
	shipped := shippedScripts(t)
	admin := t.TempDir()
	if err := os.WriteFile(filepath.Join(admin, "aws_region_prefixes.star"), []byte("fail(\"the admin copy was loaded\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	norm, staged := filepath.Join(work, "feed_v4.norm"), filepath.Join(work, "feed_v4.pre")
	feed := `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}], "ipv6_prefixes": []}`
	if err := os.WriteFile(norm, []byte(feed), 0o644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	r := RunStarPreScript(context.Background(), filepath.Join(shipped, "ip_pre_pfB_AWS_EU.star"), []string{shipped, admin}, norm, staged, &log, "_v4")
	if !r.OK || readText(t, staged) != "10.0.1.0/24\n" {
		t.Fatalf("built-in EU script with an admin aws_region_prefixes.star = %+v (log %q)", r, log.String())
	}
}

// measureChild is the argument of the test binary that runs the child of a request on stdin and reports its peak memory.
// A process that has forked carries its parent's peak resident memory (Linux counts the memory the child shared before it
// exec'd), so the test process, which holds every document the tests before built, cannot read it from the child it
// starts; a fresh process of the test binary, as small as the real parent is, can.
const measureChild = "--measure-child"

func init() {
	if len(os.Args) < 2 || os.Args[1] != measureChild {
		return
	}
	req, _ := io.ReadAll(os.Stdin)
	cmd := exec.Command(os.Args[0], starscript.Arg)
	cmd.Stdin = bytes.NewReader(req)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	status := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		status = ee.ExitCode()
	}
	fmt.Printf("%d %d\n%s", status, cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss, log.String())
	os.Exit(0)
}

// childRun runs script on a copy of feed in a child of the test binary, as the stage does, and returns its exit status and
// the child's peak resident memory in kilobytes.
func childRun(t *testing.T, script, feed, family string) (status int, maxRSSKB int64, log string) {
	shipped := shippedScripts(t)
	t.Helper()
	work := t.TempDir()
	in, out := filepath.Join(work, "in"), filepath.Join(work, "out")
	if err := os.WriteFile(in, []byte(feed), 0o644); err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal([]string{family})
	return childRunRequest(t, starscript.Request{Script: script, Dirs: []string{shipped, t.TempDir()}, Call: "transform", Args: args, Input: in, Output: out})
}

// childRunRequest runs the child of req from a fresh process of the test binary and returns its exit status, its peak
// resident memory in kilobytes and its log.
func childRunRequest(t *testing.T, r starscript.Request) (status int, maxRSSKB int64, log string) {
	t.Helper()
	req, _ := json.Marshal(r)
	cmd := exec.Command(os.Args[0], measureChild)
	cmd.Stdin = bytes.NewReader(req)
	got, err := cmd.Output()
	if err != nil {
		t.Fatalf("measuring the child: %v", err)
	}
	head, rest, _ := strings.Cut(string(got), "\n")
	if _, err := fmt.Sscanf(head, "%d %d", &status, &maxRSSKB); err != nil {
		t.Fatalf("measuring the child: %q: %v", head, err)
	}
	return status, maxRSSKB, rest
}

// A document of more than json.decode's 2,000,000 arrays and objects is refused before it is built, whatever its entries
// name, and the child holds about the text of the document: the smallest entries cost the most memory per byte built.
func TestAWSRegionScriptsRefuseADocumentOfMoreThan2000000EntriesInBoundedMemory(t *testing.T) {
	shipped := shippedScripts(t)
	entries := func(entry string) string {
		return `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "af-south-1"}` + strings.Repeat(","+entry, 2000000) + `], "ipv6_prefixes": []}`
	}
	for name, feed := range map[string]string{
		"empty entries":                       entries(`{}`),
		"minimal entries of other regions":    entries(`{"region":"x"}`),
		"entries with a prefix of the region": entries(`{"region":"af-","ip_prefix":"10.0.1.0/24"}`),
	} {
		t.Run(name, func(t *testing.T) {
			status, rss, log := childRun(t, filepath.Join(shipped, "ip_pre_pfB_AWS_AF.star"), feed, "_v4")
			if status == 0 || !strings.Contains(log, "json.decode: more than 2000000 containers") {
				t.Fatalf("status %d (log %.300q), want json.decode refusing the containers", status, log)
			}
			if rss > memScale*(int64(len(feed)>>10)+64<<10) {
				t.Errorf("the child peaked at %d MiB for a %d MiB document, want about its text", rss>>10, len(feed)>>20)
			}
		})
	}
}

// IPv6 rows that are not strings are dropped and counted as rows that are not an IPv6 prefix, as the IPv4 ones are.
func TestAWSRegionScriptsDropIPv6RowsThatAreNotStringsAndCountThem(t *testing.T) {
	feed := `{"prefixes": [], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/48", "region": "af-south-1"}, {"ipv6_prefix": 5, "region": "af-south-1"}, {"region": "af-south-1"}]}`
	r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v6")
	if !r.OK || rows != "2001:db8:1::/48\n" || !strings.Contains(log, "dropped 2 row(s) that are not an IPv6 prefix") {
		t.Fatalf("v6 = %+v rows %q (log %.300q), want the string row kept and two dropped", r, rows, log)
	}
}

// A value nested deeper than json.decode's 100 levels in one entry refuses the document before it is parsed, in a small
// amount of memory, however deep it goes.
func TestAWSRegionScriptsRefuseADeeplyNestedValueInAnEntryInBoundedMemory(t *testing.T) {
	shipped := shippedScripts(t)
	doc := func(levels int) string {
		return `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "af-south-1", "x": ` + strings.Repeat("[", levels) + strings.Repeat("]", levels) + `}], "ipv6_prefixes": []}`
	}
	for name, tc := range map[string]struct {
		levels int
		ok     bool
	}{"95 levels": {95, true}, "5000 levels": {5000, false}, "400000 levels": {400000, false}} {
		t.Run(name, func(t *testing.T) {
			status, rss, log := childRun(t, filepath.Join(shipped, "ip_pre_pfB_AWS_AF.star"), doc(tc.levels), "_v4")
			if (status == 0) != tc.ok || rss > memScale*(150<<10) {
				t.Fatalf("status %d, peak %d MiB (log %.300q), want ok=%v in a small amount of memory", status, rss>>10, log, tc.ok)
			}
		})
	}
}

// An octet or a mask of two or more digits that starts with 0 is not how a prefix is written: such a row is dropped and
// counted, as the 4.0 script does, instead of being kept beside the same network written plainly.
func TestAWSRegionScriptsDropAPrefixWithALeadingZero(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "192.0.2.0/24", "region": "eu-west-1"}, {"ip_prefix": "192.000.2.0/24", "region": "eu-west-1"},
	  {"ip_prefix": "010.0.0.0/8", "region": "eu-west-1"}, {"ip_prefix": "10.0.0.00/24", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.0.0/024", "region": "eu-west-1"}, {"ip_prefix": "10.0.0.0/08", "region": "eu-west-1"},
	  {"ip_prefix": "0.0.0.0/0", "region": "eu-west-1"}, {"ip_prefix": "10.0.0.0/8", "region": "eu-west-1"}], "ipv6_prefixes": []}`
	r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v4")
	if !r.OK || rows != "0.0.0.0/0\n10.0.0.0/8\n192.0.2.0/24\n" {
		t.Fatalf("v4 = %+v rows %q (log %.300q), want the three prefixes written without a leading zero", r, rows, log)
	}
	if !strings.Contains(log, "dropped 5 row(s) that are not an IPv4 prefix") || strings.Contains(log, "region") {
		t.Errorf("log %.300q does not count the 5 dropped rows as rows that are not a prefix, apart from any region", log)
	}
}

// An entry whose region is missing or is not a string has no region to match: it is dropped and counted, and the other
// entries publish, for one region as for all of them (as the 4.0 script does).
func TestAWSRegionScriptsDropAnEntryWithoutAStringRegion(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "10.0.0.0/24", "region": "af-south-1"}, {"ip_prefix": "10.1.0.0/24"},
	  {"ip_prefix": "10.2.0.0/24", "region": 7}, {"ip_prefix": "10.3.0.0/24", "region": null},
	  {"ip_prefix": "10.4.0.0/24", "region": {"name": "af-south-1"}}, {"ip_prefix": "10.5.0.0/24", "region": ["af-south-1"]}],
	 "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/48", "region": "af-south-1"}, {"ipv6_prefix": "2001:db8:2::/48", "region": 7}]}`
	for _, tc := range []struct{ script, family, rows, dropped string }{
		{"ip_pre_pfB_AWS_AF.star", "_v4", "10.0.0.0/24\n", "dropped 5 entries without a string region"},
		{"ip_pre_pfB_AWS_ALL_REGIONS.star", "_v4", "10.0.0.0/24\n", "dropped 5 entries without a string region"},
		{"ip_pre_pfB_AWS_AF.star", "_v6", "2001:db8:1::/48\n", "dropped 1 entries without a string region"},
		{"ip_pre_pfB_AWS_ALL_REGIONS.star", "_v6", "2001:db8:1::/48\n", "dropped 1 entries without a string region"},
	} {
		t.Run(tc.script+tc.family, func(t *testing.T) {
			r, rows, log := runShippedStar(t, tc.script, feed, tc.family)
			if !r.OK || rows != tc.rows || !strings.Contains(log, tc.dropped) {
				t.Fatalf("%s %s = %+v rows %q (log %.300q), want rows %q and %q", tc.script, tc.family, r, rows, log, tc.rows, tc.dropped)
			}
		})
	}
}

// An IPv6 row is kept only as a prefix: hex groups of 1 to 4 digits split by ':', with at most one '::' standing for the
// groups left out (eight groups without it, at most seven with it), and a mask 0-128 without a leading zero. The others
// are dropped and counted, the same rows as the 4.0 script drops.
func TestAWSRegionScriptsKeepAnIPv6RowOnlyWhenItIsAPrefix(t *testing.T) {
	entries := func(rows ...string) string {
		var b strings.Builder
		b.WriteString(`{"prefixes": [], "ipv6_prefixes": [`)
		for i, row := range rows {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, `{"ipv6_prefix": %q, "region": "af-south-1"}`, row)
		}
		b.WriteString("]}")
		return b.String()
	}
	for name, tc := range map[string]struct {
		feed, rows, dropped string
	}{
		"rows that are no prefix": {
			entries("2001:db8:1::/48", "", "# comment", "not-an-ip", "2001:db8:2::/129", "2001:db8:4::/048", "10.0.0.0/24", "2001:db8:3::/48"),
			"2001:db8:1::/48\n2001:db8:3::/48\n", "dropped 6 row(s) that are not an IPv6 prefix",
		},
		"the shape of the groups": {
			entries("2001:db8::/32", "::/0", "::1/128", "2001:0db8:0000:0000:0000:0000:0000:0001/128", "fe80::1:2/64", "1::/16",
				"2001:DB8:5::/48", "1:2:3:4:5:6:7::/112", "2001:db8:::/48", "12345::/64", ":::::::::/64", "1.2.3.4:/0", ":/0",
				"1::2::3/64", "1:2:3:4:5:6:7/112", "1:2:3:4:5:6:7:8:9/128", "1:2:3:4::5:6:7:8/128", "2001:db8:g::/48"),
			"1:2:3:4:5:6:7::/112\n1::/16\n2001:0db8:0000:0000:0000:0000:0000:0001/128\n2001:DB8:5::/48\n2001:db8::/32\n::/0\n::1/128\nfe80::1:2/64\n",
			"dropped 10 row(s) that are not an IPv6 prefix",
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", tc.feed, "_v6")
			if !r.OK || rows != tc.rows || !strings.Contains(log, tc.dropped) {
				t.Fatalf("v6 = %+v rows %q (log %.300q), want rows %q and %q", r, rows, log, tc.rows, tc.dropped)
			}
		})
	}
}

// When no IPv6 row has the shape of a prefix, nothing is left: the stage fails and the list keeps its last feed.
func TestAWSRegionScriptsFailWhenNoIPv6RowIsAPrefix(t *testing.T) {
	feed := `{"prefixes": [], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:::/48", "region": "af-south-1"},
	  {"ipv6_prefix": "12345::/64", "region": "af-south-1"}, {"ipv6_prefix": ":::::::::/64", "region": "af-south-1"},
	  {"ipv6_prefix": "1.2.3.4:/0", "region": "af-south-1"}, {"ipv6_prefix": ":/0", "region": "af-south-1"}]}`
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v6"); r.OK || r.Reason != PreScriptExit ||
		!strings.Contains(log, "no prefixes matched") {
		t.Fatalf("v6 rows of a bad shape = %+v rows %q (log %.300q), want the stage failed", r, rows, log)
	}
}
