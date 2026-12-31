//go:build linux || freebsd

package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// CheckFeedURL answers a local feed by the driver's word (#4454): Core holds no folder a local feed may sit in, so it asks
// the Outpost's localfeed job for the feed, and shows the driver's refusal.
func TestCheckFeedURLAsksTheOutpostWhetherItServesALocalFeed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"format":1,"revision":1,"projections":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := settings.Open(dir, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	const served, refused, failed = "file:///var/db/pfblockerng/served.txt", "file:///etc/master.passwd", "file:///var/db/pfblockerng/failed.txt"
	asked := make(chan string, 4)
	process.SetLink(linktest.Outpost(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		if j.Name != "localfeed" || len(j.Args) != 1 {
			return link.Outcome{Exit: 126, Err: "refused: not the localfeed job"}
		}
		asked <- j.Args[0]
		switch j.Args[0] {
		case refused:
			return link.Outcome{Exit: 126, Err: "refused: " + refused + " is not a regular file directly in a folder a local feed may sit in"}
		case failed:
			return link.Outcome{Exit: 126, Err: "refused: the localfeed job does not run in safe mode"}
		}
		_, _ = files[1].Write([]byte("192.0.2.1\n"))
		return link.Outcome{}
	}, nil))
	t.Cleanup(func() { process.SetLink(nil) })
	h := start(t, func(o *options) {
		for name, m := range feedCheckMethods(st, &update.Loop{DBDir: t.TempDir(), GeoIPDir: t.TempDir()}) {
			o.methods[name] = m
		}
	}, nil)

	if got := checkFeed(t, h, served, false); !got.Allowed || got.Reason != "" {
		t.Errorf("CheckFeedURL %s = %+v, want allowed: the Outpost serves it", served, got)
	}
	if got := checkFeed(t, h, refused, false); got.Allowed || !strings.Contains(got.Reason, "a folder a local feed may sit in") {
		t.Errorf("CheckFeedURL %s = %+v, want refused with the Outpost's reason", refused, got)
	} else if got.ReasonCode != "local_feed_unreadable" { // issue #6462
		t.Errorf("CheckFeedURL %s = %+v, want the code local_feed_unreadable", refused, got)
	}
	if got := checkFeed(t, h, failed, false); got.Allowed || !strings.Contains(got.Reason, "safe mode") || got.ReasonCode != "" {
		t.Errorf("CheckFeedURL %s = %+v, want the reason of a job that failed without a code: the file may be good", failed, got)
	}
	// each job is answered before CheckFeedURL answers, so whatever the Outpost was asked is already here
	for _, want := range []string{served, refused, failed} {
		select {
		case got := <-asked:
			if got != want {
				t.Errorf("the Outpost was asked for %q, want %q", got, want)
			}
		default:
			t.Errorf("the Outpost was never asked for %q", want)
		}
	}
}
