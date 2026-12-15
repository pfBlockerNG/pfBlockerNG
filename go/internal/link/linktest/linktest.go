// Package linktest is a fake Outpost for tests of the jobs Core and its workers ask for over the link (#4303).
package linktest

import (
	"encoding/json"
	"net"
	"os"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Outpost makes a link, answers each job request on the Outpost's end with the outcome serve returns, and returns Core's
// end. A listener request (link.Listeners, link.ListenersUp, link.ListenersDown) is answered by listeners with the sockets
// it hands over; nil holds none. serve answers a platform request (link.Platform) itself, on ctrl. The test closes both ends
// when it ends.
func Outpost(t testing.TB, serve func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome,
	listeners func(name string) (link.Bound, []*os.File)) *os.File {
	t.Helper()
	outpost, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Close(); _ = outpost.Close() })
	var answering sync.Mutex
	go func() {
		for {
			j, ctrl, files, err := link.ReadJob(outpost)
			if err != nil {
				return
			}
			go func() {
				defer ctrl.Close()
				switch j.Name {
				case link.Listeners, link.ListenersUp, link.ListenersDown:
					// one answer at a time, until its copies are closed: a copy still open holds its port, and listeners may
					// close and bind that port again for the next request (#4478)
					answering.Lock()
					defer answering.Unlock()
					var b link.Bound
					var socks []*os.File
					if listeners != nil {
						b, socks = listeners(j.Name)
					}
					_ = link.WriteBound(ctrl, b, socks)
					for _, f := range socks {
						_ = f.Close()
					}
					return
				}
				o := serve(j, ctrl, files)
				if j.Name == link.Platform {
					return
				}
				for _, f := range files {
					_ = f.Close()
				}
				_ = json.NewEncoder(ctrl).Encode(o)
			}()
		}
	}()
	return core
}
