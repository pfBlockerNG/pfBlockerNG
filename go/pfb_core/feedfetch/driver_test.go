package feedfetch_test

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// driverFeed is a fetcher whose driver port (#4454) serves body for the one URL it is asked for, over a feed directory of its
// own.
func driverFeed(t *testing.T, body *string) (*feedfetch.Fetcher, feedfetch.Feed) {
	t.Helper()
	f := &feedfetch.Fetcher{Policy: feedfetch.Policy{Local: func(_ context.Context, url string, w io.Writer) error {
		if url != "file:///var/db/pfblockerng/list.txt" {
			return errors.New("refused: " + url + " is not a regular file directly in a folder a local feed may sit in")
		}
		_, err := io.WriteString(w, *body)
		return err
	}}}
	return f, feedfetch.Feed{Dir: t.TempDir(), Name: "FEED"}
}

// A local feed the driver serves is probed by the digest of its bytes: an unchanged one is not published again, a changed one
// is.
func TestALocalFeedReadThroughTheDriverIsProbedByItsDigest(t *testing.T) {
	body := "192.0.2.1\n"
	f, feed := driverFeed(t, &body)
	req := feedfetch.Request{URL: "file:///var/db/pfblockerng/list.txt"}
	ctx := context.Background()
	if res := f.Ingest(ctx, feed, req); !res.OK {
		t.Fatalf("first ingest = %+v, want published", res)
	}
	if res := f.Probe(ctx, feed, req); !res.OK || res.Decision != feedfetch.Unchanged {
		t.Errorf("probe of the same bytes = %+v, want unchanged", res)
	}
	body = "192.0.2.2\n"
	if res := f.Probe(ctx, feed, req); !res.OK || res.Decision != feedfetch.Changed {
		t.Fatalf("probe of changed bytes = %+v, want changed", res)
	}
	if res := f.Ingest(ctx, feed, req); !res.OK {
		t.Fatalf("ingest after the probe = %+v, want published", res)
	}
	if got, err := os.ReadFile(filepath.Join(feed.Dir, "FEED.orig")); err != nil || string(got) != "192.0.2.2\n" {
		t.Errorf("published %q (%v), want the changed bytes", got, err)
	}
}

// The driver's refusal is the feed's reason and keeps the published copy; a body over the feed's ceiling is refused as a
// local feed too large, and the read stops at the ceiling.
func TestALocalFeedTheDriverRefusesOrThatIsTooLargeKeepsThePublishedCopy(t *testing.T) {
	body := strings.Repeat("192.0.2.1\n", 100)
	f, feed := driverFeed(t, &body)
	if err := os.WriteFile(filepath.Join(feed.Dir, "FEED.orig"), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res := f.Ingest(ctx, feed, feedfetch.Request{URL: "file:///etc/master.passwd"})
	if res.OK || !strings.Contains(res.Reason, "a folder a local feed may sit in") {
		t.Errorf("refused source = %+v, want the driver's reason", res)
	}
	res = f.Ingest(ctx, feed, feedfetch.Request{URL: "file:///var/db/pfblockerng/list.txt", MaxBytes: 64})
	if res.OK || res.Reason != "local_too_large" || res.Stage != "size" {
		t.Errorf("source over the ceiling = %+v, want local_too_large at the size stage", res)
	}
	if got, _ := os.ReadFile(filepath.Join(feed.Dir, "FEED.orig")); string(got) != "old\n" {
		t.Errorf("published copy %q after the refusals, want it kept", got)
	}
}

// Without the driver's port a file:// source outside Core's own folders is refused, as before any driver serves one.
func TestALocalFeedWithoutTheDriverIsRefused(t *testing.T) {
	f := &feedfetch.Fetcher{}
	if res := f.Ingest(context.Background(), feedfetch.Feed{Dir: t.TempDir(), Name: "FEED"}, feedfetch.Request{URL: "file:///var/db/pfblockerng/list.txt"}); res.OK {
		t.Errorf("ingest without the driver = %+v, want refused", res)
	}
	if reason := (feedfetch.Policy{}).Check(context.Background(), "file:///var/db/pfblockerng/list.txt", false); reason == "" {
		t.Error("Check without the driver admitted a local feed")
	}
}

// CheckFeedURL asks the driver only whether it serves the feed: it stops reading at the first bytes, however large the file.
func TestCheckStopsReadingALocalFeedAtItsFirstBytes(t *testing.T) {
	var written int64
	p := feedfetch.Policy{Local: func(_ context.Context, _ string, w io.Writer) error {
		chunk := []byte(strings.Repeat("192.0.2.1\n", 6554)) // 64 KiB
		for range 1 << 14 {                                  // 1 GiB, if nothing stops it
			n, err := w.Write(chunk)
			written += int64(n)
			if err != nil {
				return errors.New("cat: stdout: Broken pipe")
			}
		}
		return nil
	}}
	if reason := p.Check(context.Background(), "file:///var/db/pfblockerng/list.txt", false); reason != "" {
		t.Errorf("Check = %q, want the feed admitted: the driver served it", reason)
	}
	if written > 1<<20 {
		t.Errorf("Check read %d bytes, want it to stop at the first bytes", written)
	}
}

// A driver that does not answer within the request's timeout fails the feed as a timed-out read.
func TestALocalFeedTheDriverDoesNotServeInTimeTimesOut(t *testing.T) {
	f := &feedfetch.Fetcher{Policy: feedfetch.Policy{Local: func(ctx context.Context, _ string, _ io.Writer) error {
		<-ctx.Done()
		return ctx.Err()
	}}}
	res := f.Ingest(context.Background(), feedfetch.Feed{Dir: t.TempDir(), Name: "FEED"},
		feedfetch.Request{URL: "file:///var/db/pfblockerng/list.txt", Timeout: 50 * time.Millisecond})
	if res.OK || res.Reason != "local feed read timed out" {
		t.Errorf("ingest = %+v, want local feed read timed out", res)
	}
}

// An apply left outside the window ingests a local feed later than its probe (#4783 review): it publishes the bytes the file
// holds at the ingest, never the probe's, as a local file Core reads itself.
func TestALocalFeedIngestedAfterItsProbePublishesTheBytesOfTheIngest(t *testing.T) {
	body := "192.0.2.1\n"
	f, feed := driverFeed(t, &body)
	req := feedfetch.Request{URL: "file:///var/db/pfblockerng/list.txt"}
	ctx := context.Background()
	if res := f.Ingest(ctx, feed, req); !res.OK {
		t.Fatalf("first ingest = %+v, want published", res)
	}
	body = "192.0.2.2\n"
	if res := f.Probe(ctx, feed, req); !res.OK || res.Decision != feedfetch.Changed {
		t.Fatalf("probe of changed bytes = %+v, want changed", res)
	}
	body = "192.0.2.3\n"
	if res := f.Ingest(ctx, feed, req); !res.OK {
		t.Fatalf("ingest after the probe = %+v, want published", res)
	}
	if got, err := os.ReadFile(filepath.Join(feed.Dir, "FEED.orig")); err != nil || string(got) != "192.0.2.3\n" {
		t.Errorf("published %q (%v), want the bytes the file holds at the ingest", got, err)
	}
}

// A local feed grown over its ceiling is a change for the probe (#4783 review), so the ingest refuses it at the size stage,
// where a failed download is counted, as for a local file Core reads itself.
func TestALocalFeedOverItsCeilingAtTheProbeIsRefusedByTheIngest(t *testing.T) {
	body := "192.0.2.1\n"
	f, feed := driverFeed(t, &body)
	req := feedfetch.Request{URL: "file:///var/db/pfblockerng/list.txt", MaxBytes: 64}
	ctx := context.Background()
	if res := f.Ingest(ctx, feed, req); !res.OK {
		t.Fatalf("first ingest = %+v, want published", res)
	}
	body = strings.Repeat("192.0.2.1\n", 100)
	if res := f.Probe(ctx, feed, req); !res.OK || res.Decision != feedfetch.Changed {
		t.Errorf("probe of a feed over its ceiling = %+v, want changed", res)
	}
	if res := f.Ingest(ctx, feed, req); res.OK || res.Reason != "local_too_large" || res.Stage != "size" {
		t.Errorf("ingest = %+v, want local_too_large at the size stage", res)
	}
}

// A published copy with only a legacy md5 baseline (an upgrade from 4.0) is unchanged when the feed's bytes are the same, as
// for a local file Core reads itself (#4783 review).
func TestALocalFeedWithALegacyMD5BaselineIsProbedUnchanged(t *testing.T) {
	body := "192.0.2.1\n"
	f, feed := driverFeed(t, &body)
	orig := filepath.Join(feed.Dir, "FEED.orig")
	sum := md5.Sum([]byte(body))
	if err := os.WriteFile(orig, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orig+".md5", []byte(hex.EncodeToString(sum[:])), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := f.Probe(context.Background(), feed, feedfetch.Request{URL: "file:///var/db/pfblockerng/list.txt"}); !res.OK || res.Decision != feedfetch.Unchanged {
		t.Errorf("probe = %+v, want unchanged", res)
	}
}

// A read the driver finished is the feed's, even when the request's deadline passes before the fetch looks at its outcome
// (#4783 review): the deadline decides only a read that failed.
func TestALocalFeedTheDriverFinishedIsNotATimeoutWhenTheDeadlinePassesAfter(t *testing.T) {
	f := &feedfetch.Fetcher{Policy: feedfetch.Policy{Local: func(ctx context.Context, _ string, w io.Writer) error {
		_, err := io.WriteString(w, "192.0.2.1\n")
		<-ctx.Done() // the job ended just before the deadline; the fetch looks at it after
		return err
	}}}
	feed := feedfetch.Feed{Dir: t.TempDir(), Name: "FEED"}
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "file:///var/db/pfblockerng/list.txt", Timeout: 50 * time.Millisecond})
	if got, _ := os.ReadFile(filepath.Join(feed.Dir, "FEED.orig")); !res.OK || string(got) != "192.0.2.1\n" {
		t.Errorf("ingest = %+v, published %q; want the finished read published", res, got)
	}
}
