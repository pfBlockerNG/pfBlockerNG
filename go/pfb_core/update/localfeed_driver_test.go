//go:build linux || freebsd

package update

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// An existing local feed keeps refreshing through an Update (#4454): Core is told no folder a local feed may sit in, and gets
// each file:// feed's bytes from the Outpost's localfeed job, which serves them here from the file the URL names.
func TestAnUpdateReadsALocalFeedThroughTheOutpostsLocalFeedJob(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	var mu sync.Mutex
	var asked []string
	fx.link = process.NewLink(linktest.Outpost(t, func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome {
		if j.Name != "localfeed" {
			return fx.serveHook(j, ctrl, files)
		}
		mu.Lock()
		asked = append(asked, j.Args...)
		mu.Unlock()
		if len(j.Args) != 1 {
			return link.Outcome{Exit: 126, Err: "refused: the localfeed job takes one file:// URL"}
		}
		u, err := url.Parse(j.Args[0])
		if err != nil {
			return link.Outcome{Exit: 126, Err: "refused: " + err.Error()}
		}
		b, err := os.ReadFile(u.Path)
		if err != nil {
			return link.Outcome{Exit: 1, Err: err.Error()}
		}
		_, _ = files[1].Write(b)
		return link.Outcome{}
	}, nil))
	loop := fx.loop()

	if _, err := fx.runLoop(t, loop, manual()); err != nil {
		t.Fatalf("first Update = %v, want success", err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.1", "93.184.217.1"}) {
		t.Errorf("after the first Update ip-set/Abuse/ipv4 = %q, want both local feeds' addresses", got)
	}
	// a forced download refreshes every feed, which a manual Update otherwise leaves until it is due
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.2\n")
	if _, err := fx.runLoop(t, loop, Request{Trigger: "manual", Scope: "both", Force: "download"}); err != nil {
		t.Fatalf("second Update = %v, want success", err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.2", "93.184.217.1"}) {
		t.Errorf("after the source changed ip-set/Abuse/ipv4 = %q, want feed A refreshed to 93.184.216.2", got)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, name := range []string{"A.txt", "B.txt", "D.txt"} {
		if want := "file://" + filepath.Join(fx.src, name); !slices.Contains(asked, want) {
			t.Errorf("the Outpost was asked for %q, want %s among them", asked, want)
		}
	}
}
