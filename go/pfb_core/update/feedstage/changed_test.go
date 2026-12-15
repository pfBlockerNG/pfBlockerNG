package feedstage

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// stampOf reads a feed's ".orig.changed": the Unix seconds of its last new content, and whether the stamp only says the
// copy is that old at least ("since": set where no change was seen).
func stampOf(t *testing.T, path string) (int64, bool) {
	t.Helper()
	text := readFile(t, path)
	secs, since := strings.CutSuffix(text, " since")
	n, err := strconv.ParseInt(secs, 10, 64)
	if err != nil {
		t.Fatalf("%s = %q, want Unix seconds", filepath.Base(path), text)
	}
	return n, since
}

// Scenario: issue #4708, the time a feed was last downloaded with new content.
// GIVEN a remote feed whose server can change its body and its Last-Modified apart
// WHEN it is first downloaded THEN it is stamped now, as new content
// WHEN it is downloaded again byte-identical, with another Last-Modified and its copy's modification time moved
// THEN its stamp stands
// WHEN only a header timestamp of its body changes THEN it is stamped again: the copy was replaced at that time.
func TestAFeedIsStampedWhenItsDownloadHasNewContent(t *testing.T) {
	var mu sync.Mutex
	body, lastMod := "# updated 2026-01-01\n203.0.113.1\n", time.Unix(1_700_000_000, 0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Last-Modified", lastMod.UTC().Format(http.TimeFormat))
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	set := func(b string, lm time.Time) { mu.Lock(); body, lastMod = b, lm; mu.Unlock() }
	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", server.URL+"/feed")
	orig := filepath.Join(stage.Paths.FeedDir, "feed_v4.orig")
	stamp := orig + ".changed"

	before := time.Now().Unix()
	if r := run(stage, feed, "none"); r.Disposition != "changed" {
		t.Fatalf("the first download = %+v, want changed", r)
	}
	if got, since := stampOf(t, stamp); got < before || got > time.Now().Unix() || since {
		t.Fatalf("the first download's stamp = %d (since %v), want a change stamp in [%d, now]", got, since, before)
	}

	const old = "1000000000" // an earlier stamp, so that one rewritten now is told from it without waiting
	writeFile(t, stamp, old)
	set("# updated 2026-01-01\n203.0.113.1\n", time.Unix(1_800_000_000, 0))
	if err := os.Chtimes(orig, time.Unix(1_600_000_000, 0), time.Unix(1_600_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	if r := run(stage, feed, "none"); r.Disposition == "failed" {
		t.Fatalf("the byte-identical probe = %+v", r)
	}
	if got := readFile(t, orig+".lastmod"); got != "1800000000" {
		t.Fatalf("the byte-identical probe's Last-Modified = %q, want the server's new one stored", got)
	}
	if got := readFile(t, stamp); got != old {
		t.Fatalf("after a byte-identical probe the stamp = %q, want %q kept", got, old)
	}
	// A forced download replaces the copy by the same bytes.
	if r := run(stage, feed, "download"); r.Disposition == "failed" {
		t.Fatalf("the byte-identical download = %+v", r)
	}
	if got := readFile(t, stamp); got != old {
		t.Fatalf("after a byte-identical download the stamp = %q, want %q kept", got, old)
	}

	set("# updated 2026-01-02\n203.0.113.1\n", time.Unix(1_800_000_000, 0))
	before = time.Now().Unix()
	if r := run(stage, feed, "none"); r.Disposition == "failed" {
		t.Fatalf("the download with a new header = %+v", r)
	}
	if got, since := stampOf(t, stamp); got < before || since {
		t.Fatalf("after a header-only change the stamp = %d (since %v), want a change stamp from %d on", got, since, before)
	}
}

// Scenario: issue #4708, the summary's Last-Modified column describes the copy beside it.
// GIVEN a remote feed whose server sends a Last-Modified
// WHEN it is first downloaded, and WHEN a forced download repeats it with another Last-Modified, neither after a probe
// THEN the server's date is stored beside the copy each time
// WHEN its body changes size THEN the new copy is stamped as new content.
func TestADirectDownloadStoresItsLastModified(t *testing.T) {
	var lastMod atomic.Int64
	var body atomic.Value
	body.Store("203.0.113.1\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", time.Unix(lastMod.Load(), 0).UTC().Format(http.TimeFormat))
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer server.Close()
	stage := testStage(t)
	orig := filepath.Join(stage.Paths.FeedDir, "feed_v4.orig")
	feed := testFeed("ipv4", "enabled", "auto", server.URL+"/feed")
	for _, step := range []struct {
		force   string
		lastMod int64
	}{{"none", 1_700_000_000}, {"download", 1_800_000_000}} {
		lastMod.Store(step.lastMod)
		if r := run(stage, feed, step.force); r.Disposition == "failed" {
			t.Fatalf("the download (force %s) = %+v", step.force, r)
		}
		if got, err := os.ReadFile(orig + ".lastmod"); err != nil || string(got) != strconv.FormatInt(step.lastMod, 10) {
			t.Errorf("after the download (force %s) the Last-Modified = %q (%v), want %d", step.force, got, err, step.lastMod)
		}
	}

	const old = "1000000000"
	writeFile(t, orig+".changed", old)
	body.Store("203.0.113.1\n203.0.113.2\n")
	if r := run(stage, feed, "download"); r.Disposition != "changed" {
		t.Fatalf("the download of a longer body = %+v, want changed", r)
	}
	if got := readFile(t, orig+".changed"); got == old {
		t.Errorf("a copy of another size kept the stamp %q", got)
	}
}

// Scenario: issue #4708, a feed published before the stamp existed (the first Update after the upgrade).
// GIVEN a published custom list with no stamp
// WHEN a run finds its text unchanged THEN it is stamped "since" now: no change was seen, only that the copy is that old
// WHEN another run finds it unchanged THEN the stamp stands
// WHEN its text changes THEN it gets a change stamp.
func TestAFeedWithNoStampIsStampedSinceItsNextRun(t *testing.T) {
	stage := testStage(t)
	orig := filepath.Join(stage.Paths.FeedDir, "Test_custom_v4.orig")
	stamp := orig + ".changed"
	writeFile(t, orig, "203.0.113.1\n")
	feed := Feed{ID: "custom:ipv4:Test", Kind: "ipv4", Name: "Test_custom_v4", State: "enabled", Format: "auto", Custom: true,
		CustomText: "203.0.113.1\n"}

	before := time.Now().Unix()
	if r := run(stage, feed, "none"); r.Disposition == "failed" {
		t.Fatalf("the unchanged run = %+v", r)
	}
	if got, since := stampOf(t, stamp); got < before || !since {
		t.Fatalf("an unstamped feed's stamp = %d (since %v), want a since stamp from %d on", got, since, before)
	}
	const old = "1000000000 since"
	writeFile(t, stamp, old)
	if r := run(stage, feed, "none"); r.Disposition == "failed" {
		t.Fatalf("the second unchanged run = %+v", r)
	}
	if got := readFile(t, stamp); got != old {
		t.Fatalf("after an unchanged run the stamp = %q, want %q kept", got, old)
	}
	feed.CustomText = "203.0.113.2\n"
	if r := run(stage, feed, "none"); r.Disposition != "changed" {
		t.Fatalf("the changed run = %+v", r)
	}
	if got, since := stampOf(t, stamp); got < before || since {
		t.Fatalf("after new text the stamp = %d (since %v), want a change stamp", got, since)
	}
}

// Scenario: issue #4708, the stamp and the copy it describes are one publication.
// GIVEN a published custom list
// WHEN its new text is committed THEN the COMMIT that renames the new copy into place renames its new stamp too, and
// Recover reads that COMMIT as a valid one, so it would finish the stamp together with the copy.
func TestTheStampIsPublishedInTheCommitOfItsCopy(t *testing.T) {
	stage := testStage(t)
	dir := stage.Paths.FeedDir
	writeFile(t, filepath.Join(dir, "Test_custom_v4.orig"), "203.0.113.1\n")
	var ops []commitOp
	saved := step
	t.Cleanup(func() { step = saved })
	step = func(name string) {
		if name != "committed" {
			return
		}
		got, ok, err := readCommit(filepath.Join(dir, runPrefix+"Test_custom_v4"), "Test_custom_v4")
		if !ok || err != nil {
			t.Errorf("Recover reads the COMMIT as ok=%v, %v; want it accepted", ok, err)
		}
		ops = got
	}
	r := stage.Run(t.Context(), Feed{ID: "custom:ipv4:Test", Kind: "ipv4", Name: "Test_custom_v4", State: "enabled",
		Format: "auto", Custom: true, CustomText: "203.0.113.2\n"}, Change{Force: "none"})
	step = saved
	if r.Disposition != "changed" {
		t.Fatalf("the run = %+v, want changed", r)
	}
	for _, name := range []string{"Test_custom_v4.orig", "Test_custom_v4.orig.changed"} {
		if !slices.Contains(ops, commitOp{"rename", name}) {
			t.Errorf("the COMMIT %v does not rename %s", ops, name)
		}
	}
}

// failOnce makes the first fault seam call of op on path fail with EIO, once armed.
func failOnce(t *testing.T, armed *bool, calls map[[2]string]bool) {
	t.Helper()
	withFault(t, func(op, path string) error {
		key := [2]string{op, path}
		if *armed && calls[key] {
			delete(calls, key)
			return syscall.EIO
		}
		return nil
	})
}

// Scenario: issue #4708, a stamp that cannot be written never describes another copy.
// GIVEN a published custom list with a stamp
// WHEN new text is published but the run cannot compare its copy with the published one THEN the stale stamp is removed
// in the same publish
// WHEN the removal of the run's stamp fails as well THEN the run fails at publish and the feed folder keeps its baseline
// WHEN the text is unchanged and the stamp cannot be read THEN the stamp stands.
func TestAStampThatCannotBeWrittenNeverDescribesAnotherCopy(t *testing.T) {
	stage := testStage(t)
	dir := stage.Paths.FeedDir
	orig := filepath.Join(dir, "Test_custom_v4.orig")
	stamp := filepath.Join(dir, "Test_custom_v4"+ChangedStamp)
	runStamp := filepath.Join(dir, runPrefix+"Test_custom_v4", "Test_custom_v4"+ChangedStamp)
	feed := Feed{ID: "custom:ipv4:Test", Kind: "ipv4", Name: "Test_custom_v4", State: "enabled", Format: "auto", Custom: true}
	const old = "1000000000"
	armed := false
	saved := step
	t.Cleanup(func() { step = saved })
	step = func(name string) { armed = armed || name == "custom-staged" }

	writeFile(t, orig, "203.0.113.1\n")
	writeFile(t, stamp, old)
	failOnce(t, &armed, map[[2]string]bool{{"lstat", orig}: true})
	feed.CustomText = "203.0.113.2\n"
	if r := run(stage, feed, "none"); r.Disposition != "changed" {
		t.Fatalf("the run whose copy cannot be compared = %+v, want changed", r)
	}
	if _, err := os.Lstat(stamp); err == nil {
		t.Errorf("the new copy was published beside the stamp %q of the old one", readFile(t, stamp))
	}

	writeFile(t, stamp, old)
	baseline := publishedState(t, dir)
	armed = false
	failOnce(t, &armed, map[[2]string]bool{{"lstat", orig}: true, {"remove", runStamp}: true})
	feed.CustomText = "203.0.113.3\n"
	if r := run(stage, feed, "none"); r.Disposition != "failed" || r.Stage != "publish" || r.Reason != "parsed_publish_failed" {
		t.Errorf("the run whose stale stamp cannot be removed = %+v, want failed at publish with parsed_publish_failed", r)
	}
	if got := publishedState(t, dir); !reflect.DeepEqual(got, baseline) {
		t.Errorf("the feed folder is\n %q\nwant the baseline\n %q", got, baseline)
	}
	runLeftovers(t, dir, "after the failed publish")

	feed.CustomText = readFile(t, orig)
	armed = true
	failOnce(t, &armed, map[[2]string]bool{{"lstat", runStamp}: true})
	if r := run(stage, feed, "none"); r.Disposition == "failed" {
		t.Fatalf("the unchanged run = %+v", r)
	}
	if got, err := os.ReadFile(stamp); err != nil || string(got) != old {
		t.Errorf("after an unchanged run that could not read the stamp it is %q (%v), want %q kept", got, err, old)
	}
}

// Scenario: issue #4708, a stamp that is no stamp is repaired.
// GIVEN a published custom list whose stamp is not Unix seconds, or is not after the epoch
// WHEN a run finds its text unchanged THEN it is stamped "since" now, as a feed with no stamp is.
func TestAMalformedStampIsReplacedBySinceAtTheNextRun(t *testing.T) {
	for _, bad := range []string{"garbage", "0", "-5", "12 since since", ""} {
		stage := testStage(t)
		orig := filepath.Join(stage.Paths.FeedDir, "Test_custom_v4.orig")
		writeFile(t, orig, "203.0.113.1\n")
		writeFile(t, filepath.Join(stage.Paths.FeedDir, "Test_custom_v4"+ChangedStamp), bad)
		before := time.Now().Unix()
		if r := run(stage, Feed{ID: "custom:ipv4:Test", Kind: "ipv4", Name: "Test_custom_v4", State: "enabled", Format: "auto",
			Custom: true, CustomText: "203.0.113.1\n"}, "none"); r.Disposition == "failed" {
			t.Fatalf("%q: the unchanged run = %+v", bad, r)
		}
		if got, since := stampOf(t, filepath.Join(stage.Paths.FeedDir, "Test_custom_v4"+ChangedStamp)); got < before || !since {
			t.Errorf("the stamp %q became %d (since %v), want a since stamp from %d on", bad, got, since, before)
		}
	}
}
