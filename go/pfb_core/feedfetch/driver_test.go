package feedfetch_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// driverFeed is a fetcher whose driver port (#4454) serves body for the one URL it is asked for, counting each read, over a
// feed directory of its own.
func driverFeed(t *testing.T, body *string) (*feedfetch.Fetcher, feedfetch.Feed, *int) {
	t.Helper()
	reads := new(int)
	f := &feedfetch.Fetcher{Policy: feedfetch.Policy{Local: func(_ context.Context, url string, w io.Writer) error {
		*reads++
		if url != "file:///var/db/pfblockerng/list.txt" {
			return errors.New("refused: " + url + " is not a regular file directly in a folder a local feed may sit in")
		}
		_, err := io.WriteString(w, *body)
		return err
	}}}
	return f, feedfetch.Feed{Dir: t.TempDir(), Name: "FEED"}, reads
}

// A local feed the driver serves is probed by the digest of its bytes and published from the probe's body, so one refresh
// reads it once; an unchanged one is not published again.
func TestALocalFeedReadThroughTheDriverIsProbedByItsDigestAndPublishedFromTheProbe(t *testing.T) {
	body := "192.0.2.1\n"
	f, feed, reads := driverFeed(t, &body)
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
	before := *reads
	if res := f.Ingest(ctx, feed, req); !res.OK {
		t.Fatalf("ingest after the probe = %+v, want published", res)
	}
	if *reads != before {
		t.Errorf("the ingest read the feed again (%d reads, want %d): the probe's body is the one published", *reads, before)
	}
	if got, err := os.ReadFile(filepath.Join(feed.Dir, "FEED.orig")); err != nil || string(got) != "192.0.2.2\n" {
		t.Errorf("published %q (%v), want the changed bytes", got, err)
	}
}

// The driver's refusal is the feed's reason and keeps the published copy; a body over the feed's ceiling is refused as a
// local feed too large, and the read stops at the ceiling.
func TestALocalFeedTheDriverRefusesOrThatIsTooLargeKeepsThePublishedCopy(t *testing.T) {
	body := strings.Repeat("192.0.2.1\n", 100)
	f, feed, _ := driverFeed(t, &body)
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
