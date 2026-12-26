package worklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// fixture is one IPv4 group "G4" with one feed "A" in a temporary feed folder, published once from baseline.
type fixture struct {
	down  *atomic.Bool // the source answers 404 (keptFixture)
	dir   string
	stage *feedstage.Stage
	group map[string]any
}

func newFixture(t *testing.T, url string) *fixture {
	t.Helper()
	dir := t.TempDir()
	base := filepath.Join(dir, "A_v4")
	writeFile(t, base+".orig", "1.2.3.4\n")
	writeFile(t, base+".orig.xxhash128", digest.Bytes([]byte("1.2.3.4\n")))
	writeFile(t, base+".parsed.ip", "1.2.3.4\n")
	fetcher := &feedfetch.Fetcher{Policy: remotePolicy(), RetryDelay: 1}
	return &fixture{
		dir:   dir,
		stage: &feedstage.Stage{Paths: feedstage.Paths{FeedDir: dir}, Fetcher: fetcher},
		group: map[string]any{"name": "G4", "action": "Deny_Inbound", "updateFrequency": "01hour", "bindAddress": "",
			"customList": "", "whoisConvert": false, "suppressionCidr": int64(0),
			"listClass": "deny", "entries": []any{map[string]any{"header": "A", "state": "enabled", "format": "auto", "url": url,
				"credentials": ""}}},
	}
}

func (f *fixture) setURL(url string) {
	f.group["entries"].([]any)[0].(map[string]any)["url"] = url
}

// country makes the fixture's entry a country.
func (f *fixture) country(code string) {
	row := f.row()
	row["kind"], row["code"], row["url"], row["format"] = "country", code, "", "auto"
}

// input is the request in, with the fixture's group as the only settings and its stage for IPv4.
func (f *fixture) input(in Input) Input {
	empty := map[string]any{"groups": []any{}}
	in.Stages = map[string]*feedstage.Stage{"ipv4": f.stage}
	in.Settings = map[string]map[string]any{"feeds/ipv4": {"groups": []any{f.group}}, "feeds/ipv6": empty, "feeds/dnsbl": empty}
	return in
}

func (f *fixture) path(suffix string) string { return filepath.Join(f.dir, "A_v4"+suffix) }

func build(t *testing.T, in Input) Plan {
	t.Helper()
	plan, err := Build(context.Background(), in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return plan
}

func onlyItem(t *testing.T, plan Plan) Item {
	t.Helper()
	if len(plan.Items) != 1 {
		t.Fatalf("items = %+v, want one", plan.Items)
	}
	return plan.Items[0]
}

// servedBodies serves a fixed body per path.
func servedBodies(t *testing.T, bodies map[string]string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Scenario: a probe body kept for one source is never published for another (issue #4038, note from the review of #4195),
// and one kept for the same source is used once, as today's ingest uses the probe's body.
// Given an Update probed the feed at /old and kept the changed body,
// When the feed's source stays or moves to /new and its fail marker adds it to the next walk, which runs it without a probe,
// Then the stage publishes the kept body for the same source, and what /new serves for another: the kept body was dropped.
func TestKeptProbeBodyIsPublishedOnlyForItsSource(t *testing.T) {
	for _, c := range []struct {
		name, path, want string
		kept             bool
	}{
		{"same source", "/old", "9.9.9.9\n", true},
		{"another source", "/new", "5.6.7.8\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			bodies := map[string]string{"/old": "9.9.9.9\n", "/new": "5.6.7.8\n"}
			srv := servedBodies(t, bodies)
			f := newFixture(t, remoteURL(srv)+"/old")
			build(t, f.input(Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}})) // an Update that ends before its feed stage
			if !present(f.path(".probe")) || !present(f.path(".probe.src")) {
				t.Fatal("before: the changed probe body and the record of its source stand")
			}
			bodies["/old"] = "1.1.1.1\n" // what /old serves now is not what the probe kept
			f.setURL(remoteURL(srv) + c.path)
			writeFile(t, f.path(".fail"), "")
			item := onlyItem(t, build(t, f.input(Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}})))
			if present(f.path(".probe")) != c.kept {
				t.Fatalf("the kept probe body stands %v after the work list, want %v", present(f.path(".probe")), c.kept)
			}
			if item.Change.Verdict != feedstage.VerdictChanged {
				t.Fatalf("change = %+v, want changed from the fail marker", item.Change)
			}
			if r := f.stage.Run(context.Background(), item.Feed, item.Change); r.Disposition != "changed" {
				t.Fatalf("run = %+v, want changed", r)
			}
			if got, _ := os.ReadFile(f.path(".orig")); string(got) != c.want {
				t.Fatalf("published %q, want %q", got, c.want)
			}
		})
	}
}

// A probe body with no record of its source, or a record that is no regular file, is of an unknown source: dropped.
func TestProbeWithoutASourceRecordIsDropped(t *testing.T) {
	for _, record := range []string{"none", "dir"} {
		t.Run(record, func(t *testing.T) {
			f := newFixture(t, "http://192.0.2.1/list")
			writeFile(t, f.path(".probe"), "9.9.9.9\n")
			writeFile(t, f.path(".probe.etag"), "\"x\"")
			if record == "dir" {
				if err := os.Mkdir(f.path(".probe.src"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			build(t, f.input(Input{Trigger: "manual", Scope: "both", Force: "none"}))
			for _, suffix := range []string{".probe", ".probe.etag"} {
				if present(f.path(suffix)) {
					t.Errorf("%s stands, want it dropped with the body of an unknown source", suffix)
				}
			}
		})
	}
}

// The source record of a kept probe holds no credential in clear: it names the source by a digest only.
func TestProbeSourceRecordHoldsNoCredential(t *testing.T) {
	var asked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(true)
		_, _ = w.Write([]byte("9.9.9.9\n"))
	}))
	t.Cleanup(srv.Close)
	f := newFixture(t, remoteURL(srv)+"/list")
	f.group["entries"].([]any)[0].(map[string]any)["credentials"] = "operator:s3cret-pass"
	in := f.input(Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}})
	build(t, in)
	if !asked.Load() {
		t.Fatal("the feed was not probed")
	}
	record, err := os.ReadFile(f.path(".probe.src"))
	if err != nil {
		t.Fatalf("no source record beside the kept probe body: %v", err)
	}
	if info, _ := os.Stat(f.path(".probe.src")); info.Mode().Perm() != 0o600 {
		t.Fatalf("the source record's mode = %v, want 0600: only its owner reads it", info.Mode().Perm())
	}
	for _, secret := range []string{"operator", "s3cret-pass", remoteURL(srv)} {
		if strings.Contains(string(record), secret) {
			t.Fatalf("the source record %q holds %q", record, secret)
		}
	}
}

// Stage 6 finishes what an earlier run left in the feed folder (feedstage.Recover) before it probes.
func TestRecoverRunsBeforeTheProbe(t *testing.T) {
	var f *fixture
	var probed, recovered atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probed.Store(true)
		recovered.Store(!present(filepath.Join(f.dir, ".pfbrun-A_v4")))
		_, _ = w.Write([]byte("1.2.3.4\n"))
	}))
	t.Cleanup(srv.Close)
	f = newFixture(t, remoteURL(srv)+"/list")
	// What a killed run leaves: an uncommitted run folder, which only Recover takes (the probe never touches one), and a
	// probe temporary.
	if err := os.Mkdir(filepath.Join(f.dir, ".pfbrun-A_v4"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.path(".probe.part"), "half a body")
	build(t, f.input(Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}))
	if !probed.Load() || !recovered.Load() || present(f.path(".probe.part")) {
		t.Fatalf("probed %v, run folder gone at the probe %v, temporary stands after %v; want both removed by Recover "+
			"before the probe", probed.Load(), recovered.Load(), present(f.path(".probe.part")))
	}
}

// A feed folder Recover refuses stops every feed in it: none is probed, run or given an outcome.
func TestUnrecoverableFolderStopsItsFeeds(t *testing.T) {
	f := newFixture(t, "http://192.0.2.1/list")
	writeFile(t, filepath.Join(f.dir, ".pfbrun-A_v4"), "") // a run folder that is no directory
	writeFile(t, f.path(".fail"), "")
	item := onlyItem(t, build(t, f.input(Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}})))
	if item.Stopped == "" || item.Outcome != "" || item.Checked {
		t.Fatalf("item = %+v, want stopped without a check or an outcome", item)
	}
}

// SkipFeedPassed is today's skipfeed limit against today's failures, as pfb_download_failure() reads it: the failure the
// run may add is counted, so a feed at the limit removes its marker instead of creating it.
func TestSkipFeedPassed(t *testing.T) {
	for _, c := range []struct {
		skip, failures int
		want           bool
	}{{0, 5, false}, {3, 2, false}, {2, 2, true}, {1, 3, true}} {
		f := newFixture(t, "http://192.0.2.1/list")
		in := f.input(Input{Trigger: "manual", Scope: "both", Force: "none"})
		in.SkipFeed, in.Failures = c.skip, map[string]int{"A_v4": c.failures}
		if got := onlyItem(t, build(t, in)).Feed.SkipFeedPassed; got != c.want {
			t.Errorf("skipfeed %d, failures %d: SkipFeedPassed = %v, want %v", c.skip, c.failures, got, c.want)
		}
	}
}

// A group's custom list is a feed of its own on a manual Update, which compares its text (feedstage); a scheduled
// Update never runs it, as today's scheduled pass does not select it. An apply Update runs it (#3977, owner 2026-11-27):
// a page save asks for an apply, and a custom list it edited is rebuilt there, one left as it was being a no-op.
func TestCustomListRunsOnManualAndApply(t *testing.T) {
	f := newFixture(t, "http://192.0.2.1/list")
	f.group["customList"] = "198.51.100.7\n"
	f.group["whoisConvert"] = true
	for _, c := range []struct {
		req  Input
		want int
	}{
		{Input{Trigger: "manual", Scope: "ip", Force: "parse"}, 2},
		{Input{Trigger: "apply"}, 1},
		{Input{Trigger: "manual", Scope: "dnsbl", Force: "none"}, 0},
		{Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, 1},
	} {
		writeFile(t, f.path(".fail"), "") // a scheduled check without a probe
		plan := build(t, f.input(c.req))
		if len(plan.Items) != c.want {
			t.Fatalf("%+v: items %+v, want %d", c.req, plan.Items, c.want)
		}
		if c.req.Trigger == "apply" {
			if item := plan.Items[0]; item.Feed.ID != "custom:ipv4:G4" || item.Change.Force != "none" {
				t.Fatalf("apply item %+v, want the custom list with force none: it compares its own text", item)
			}
		}
		if c.want != 2 {
			continue
		}
		custom := plan.Items[1]
		want := feedstage.Feed{ID: "custom:ipv4:G4", Kind: "ipv4", Name: "G4_custom_v4", Group: "G4", State: "enabled", Format: "auto",
			Custom: true, CustomText: "198.51.100.7\n", WhoisConvert: true, Resolved: true}
		if !reflect.DeepEqual(custom.Feed, want) || custom.Change.Force != c.req.Force {
			t.Fatalf("%+v: custom item %+v, want feed %+v with force %s", c.req, custom, want, c.req.Force)
		}
	}
}

// A feed is resolved from its projection rows as the stage reads it.
func TestFeedResolvedFromTheSettings(t *testing.T) {
	f := newFixture(t, "https://feed.example/list")
	f.group["bindAddress"], f.group["bindAddressV6"], f.group["suppressionCidr"] = "192.0.2.7", "2001:db8::7", int64(20)
	row := f.group["entries"].([]any)[0].(map[string]any)
	row["state"], row["format"], row["credentials"] = "flex", "regex", "user:p%40ss"
	row["preScript"], row["postScript"] = "pre.sh", "post.sh"
	got := onlyItem(t, build(t, f.input(Input{Trigger: "manual", Scope: "ip", Force: "parse"}))).Feed
	want := feedstage.Feed{ID: "ipv4:A_v4", Kind: "ipv4", Name: "A_v4", Group: "G4", State: "flex", Format: "regex",
		Source: "https://feed.example/list", Username: "user", Password: "p@ss", BindAddress: netip.MustParseAddr("192.0.2.7"),
		BindAddressV6: netip.MustParseAddr("2001:db8::7"),
		PreScript:     "pre.sh", PostScript: "post.sh", SuppressionCIDR: 20}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("feed\n got  %+v\n want %+v", got, want)
	}
}

// Issue #5976: each feed of a group has its own scripts, and the group's custom list has none.
func TestEachFeedHasItsOwnScripts(t *testing.T) {
	f := newFixture(t, "https://feed.example/list")
	feed := func(header, pre, post string) map[string]any {
		return map[string]any{"header": header, "state": "enabled", "format": "auto", "url": "https://feed.example/" + header, "preScript": pre, "postScript": post}
	}
	f.group["entries"], f.group["customList"] = []any{feed("A", "ip_pre_a.star", ""), feed("B", "ip_pre_b.star", "ip_post_b.star"), feed("C", "", "")}, "198.51.100.7\n"
	got := map[string][2]string{}
	for _, feed := range Enabled(f.input(Input{}), "ip") {
		got[feed.Name] = [2]string{feed.PreScript, feed.PostScript}
	}
	want := map[string][2]string{"A_v4": {"ip_pre_a.star", ""}, "B_v4": {"ip_pre_b.star", "ip_post_b.star"}, "C_v4": {}, "G4_custom_v4": {}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scripts %v, want %v", got, want)
	}
}

// A request the Core API never sends is refused whole: Build decides nothing for it.
func TestRequestOutsideTheProtocolIsRefused(t *testing.T) {
	f := newFixture(t, "http://192.0.2.1/list")
	for _, req := range []Input{{Trigger: "bogus"}, {Trigger: "manual", Scope: "all", Force: "none"},
		{Trigger: "manual", Scope: "ip", Force: "reload"}, {Trigger: ""}} {
		if _, err := Build(context.Background(), f.input(req)); err == nil {
			t.Errorf("%+v: accepted, want refused", req)
		}
	}
}

// Scenario: what one address said about its list is never asked of another (issue #5692): a server that has a list older than the
// published one would answer "not modified", and the feed would stay on the former list.
// Given an Update published a feed's list with its validators,
// When the feed's address changes, by the user or in the feeds catalog, and an Update checks it,
// Then the check sends the new address no validator, and finds its list; at the same address it sends them.
func TestAMovedFeedIsAskedForWithoutTheFormerValidators(t *testing.T) {
	const date = "Thu, 01 Jan 2026 00:00:00 GMT"
	manual := Input{Trigger: "manual", Scope: "ip", Force: "none"}
	for _, c := range []struct {
		name, path string
		validator  string                         // the header the server sends
		between    func(t *testing.T, f *fixture) // what happens before the check, with the new address
		verdict    feedstage.Verdict
	}{
		{"same address", "/old", "Last-Modified", nil, feedstage.VerdictUnchanged},
		{"another address", "/new", "Last-Modified", nil, feedstage.VerdictChanged},
		{"another address, by its ETag", "/new", "ETag", nil, feedstage.VerdictChanged},
		{"another address after an Update without a check", "/new", "ETag", func(t *testing.T, f *fixture) { build(t, f.input(manual)) }, feedstage.VerdictChanged},
		{"another address, first checked by an earlier release", "/new", "ETag", func(t *testing.T, f *fixture) {
			if err := os.Remove(f.path(feedstage.CopySource)); err != nil {
				t.Fatal(err)
			}
		}, feedstage.VerdictChanged},
		{"the same address after an Update from another kind of source", "/old", "ETag", func(t *testing.T, f *fixture) {
			row := f.row()
			url := row["url"]
			row["url"], row["format"] = "AS64500", "asn"
			build(t, f.input(manual))
			row["url"], row["format"] = url, "auto"
			writeFile(t, f.path(".orig"), "9.9.9.9\n")
			writeFile(t, f.path(".orig.xxhash128"), digest.Bytes([]byte("9.9.9.9\n")))
		}, feedstage.VerdictChanged},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("If-Modified-Since") != "" || r.Header.Get("If-None-Match") != "" {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set(c.validator, map[string]string{"Last-Modified": date, "ETag": `"same"`}[c.validator])
				_, _ = w.Write([]byte(map[string]string{"/old": "1.2.3.4\n", "/new": "5.6.7.8\n"}[r.URL.Path]))
			}))
			t.Cleanup(srv.Close)
			check := Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}
			f := newFixture(t, remoteURL(srv)+"/old")
			if item := onlyItem(t, build(t, f.input(check))); item.Change.Verdict != feedstage.VerdictUnchanged ||
				!present(f.path(map[string]string{"Last-Modified": ".orig.lastmod", "ETag": ".orig.etag"}[c.validator])) {
				t.Fatalf("before: %+v, want an unchanged feed with a validator", item)
			}
			writeFile(t, f.path(".orig.size"), "8") // of an FTP source
			f.setURL(remoteURL(srv) + c.path)
			if c.between != nil {
				c.between(t, f)
			}
			if item := onlyItem(t, build(t, f.input(check))); item.Change.Verdict != c.verdict {
				t.Errorf("the check finds %q, want %q", item.Change.Verdict, c.verdict)
			}
			if kept := present(f.path(".orig.size")); kept != (c.verdict == feedstage.VerdictUnchanged) {
				t.Errorf("the size of the former file is kept: %v", kept)
			}
		})
	}
}
