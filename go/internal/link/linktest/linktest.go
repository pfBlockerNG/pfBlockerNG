// Package linktest is a fake Outpost for tests of the jobs Core and its workers ask for over the link (#4303).
package linktest

import (
	"encoding/json"
	"net"
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Outpost makes a link, answers each job request on the Outpost's end with the outcome serve returns, and returns Core's
// end. The test closes both ends when it ends.
func Outpost(t testing.TB, serve func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome) *os.File {
	t.Helper()
	outpost, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Close(); _ = outpost.Close() })
	go func() {
		for {
			j, ctrl, files, err := link.ReadJob(outpost)
			if err != nil {
				return
			}
			go func() {
				defer ctrl.Close()
				o := serve(j, ctrl, files)
				for _, f := range files {
					_ = f.Close()
				}
				_ = json.NewEncoder(ctrl).Encode(o)
			}()
		}
	}()
	return core
}
