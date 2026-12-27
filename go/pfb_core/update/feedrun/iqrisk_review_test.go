package feedrun

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gzipped(t *testing.T, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	io.WriteString(zw, text)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// issue #4256: a configured script makes the check of a due feed whose source is unchanged parse its download again (issue #6095), which
// splits that with the categories now selected.
func TestAnUnchangedETFeedWithAScriptSplitsItsKeptDownloadAgain(t *testing.T) {
	srv, requests := etServer(t, gzipped(t, etCSV))
	stage := testStage(t)
	stage.Fetcher.ETDir = t.TempDir()
	stage.Fetcher.ETBlock = []string{"ET_Cnc"}
	scriptDir := t.TempDir()
	stage.ScriptDirs = []string{scriptDir}
	if err := os.WriteFile(filepath.Join(scriptDir, "ip_post_test.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/iprepdata.txt.gz")
	feed.PostScript = "ip_post_test.sh"
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the first run = %+v", r)
	}
	before := requests.Load()

	stage.Fetcher.ETBlock = []string{"ET_P2P"}
	r := stage.Run(context.Background(), &feed, Job{Ask: Check})

	if r.Outcome == "failed" {
		t.Fatalf("the unchanged run = %+v", r)
	}
	got := readFile(t, filepath.Join(stage.Dirs["ipv4"], "feed_v4.parsed.ip"))
	if !strings.Contains(got, "198.51.100.40") || strings.Contains(got, "192.0.2.10") {
		t.Errorf("the unchanged run's list %q, want ET_P2P's address alone", got)
	}
	if n := requests.Load(); n != before+1 {
		t.Errorf("%d requests, want %d: an unchanged run asks once and transfers nothing", n, before+1)
	}
}

// globCtx is cancelled from the moment a file matches its pattern, and stays cancelled, as a context does.
type globCtx struct {
	context.Context
	pattern   string
	cancelled *bool
}

func (c globCtx) Err() error {
	if m, _ := filepath.Glob(c.pattern); len(m) > 0 {
		*c.cancelled = true
	}
	if *c.cancelled {
		return context.Canceled
	}
	return nil
}

// A Reload cancelled while it splits the kept download again is cancelled, not a failed feed: it counts against no retry cap.
func TestAReloadCancelledDuringTheETSplitIsCancelled(t *testing.T) {
	srv, _ := etServer(t, gzipped(t, etCSV))
	stage := testStage(t)
	stage.Fetcher.ETDir = t.TempDir()
	stage.Fetcher.ETBlock = []string{"ET_Cnc"}
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/iprepdata.txt.gz")
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the first run = %+v", r)
	}
	ctx := globCtx{context.Background(), filepath.Join(stage.Dirs["ipv4"], runPrefix+feed.Stem, ".pfbstage_*"), new(bool)}

	r := stage.Run(ctx, &feed, Job{Parse: true})

	if r.Outcome != "failed" || r.Reason != "cancelled" {
		t.Errorf("the cancelled Reload = %+v, want failed, cancelled", r)
	}
}

// A Reload whose kept download does not split is no failed transfer: today's reuse arm logs no FAIL line for it, so it
// never counts against the retry cap (pfb_failures()).
func TestAReloadWhoseKeptDownloadDoesNotSplitIsNoFailedTransfer(t *testing.T) {
	srv, _ := etServer(t, gzipped(t, etCSV))
	stage := testStage(t)
	stage.Fetcher.ETDir = t.TempDir()
	stage.Fetcher.ETBlock = []string{"ET_Cnc"}
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/iprepdata.txt.gz")
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the first run = %+v", r)
	}
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], "feed_v4.raw"), "\x1f\x8bno gzip\n")

	r := runs(stage, feed, "parse")

	if r.Outcome != "failed" || r.Stage == "fetch" {
		t.Errorf("the Reload = %+v, want failed at a stage other than fetch", r)
	}
}

// deadlineCtx has passed its deadline from the moment a file matches its pattern.
type deadlineCtx struct{ globCtx }

func (c deadlineCtx) Err() error {
	if c.globCtx.Err() != nil {
		return context.DeadlineExceeded
	}
	return nil
}

// A Reload whose split outlives the Update's deadline is a failed split, not a cancellation, as a transfer past its deadline
// is a failed download.
func TestAReloadPastItsDeadlineDuringTheETSplitIsAFailedSplit(t *testing.T) {
	srv, _ := etServer(t, gzipped(t, etCSV))
	stage := testStage(t)
	stage.Fetcher.ETDir = t.TempDir()
	stage.Fetcher.ETBlock = []string{"ET_Cnc"}
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/iprepdata.txt.gz")
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the first run = %+v", r)
	}
	ctx := deadlineCtx{globCtx{context.Background(), filepath.Join(stage.Dirs["ipv4"], runPrefix+feed.Stem, ".pfbstage_*"), new(bool)}}

	r := stage.Run(ctx, &feed, Job{Parse: true})

	if r.Outcome != "failed" || r.Reason == "cancelled" || r.Stage != "parse" {
		t.Errorf("the Reload past its deadline = %+v, want a failed split at stage parse", r)
	}
}
