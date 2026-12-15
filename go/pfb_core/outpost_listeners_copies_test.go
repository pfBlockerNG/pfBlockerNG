package main

import (
	"context"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// Scenario (#4478): a settings change has Core ask for the SPOA listener while pfB-DNS stops and starts again. Core's copies of the
// sockets that answer carried are closed before pfB-DNS's request leaves Core: a copy still open holds its port, so an Outpost that
// closes and binds the port again for that request would be refused with "address already in use".
func TestCoreClosesTheSocketsItDoesNotKeepBeforeItsNextListenerRequest(t *testing.T) {
	// the answer carries one pipe's write end this many times: the fake Outpost closes it once, and Core closes every copy, which
	// takes longer than its next request does
	const copies = 5000
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	o := &outpostListeners{spoa: &spoaEngine{}, logf: t.Errorf} // it logs only a request that failed: Core then held no copies
	var down sync.WaitGroup
	asked := false
	core := linktest.Outpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome {
		return link.Outcome{Exit: 127, Err: "the fake Outpost runs no job"}
	}, func(name string) (link.Bound, []*os.File) {
		if name == link.ListenersDown {
			asked = true
			fd, err := link.FD(read)
			if err != nil {
				t.Errorf("the pipe's read end: %v", err)
			} else if _, err := syscall.Read(fd, make([]byte, 1)); err != nil { // end of file once no copy is open, else EAGAIN
				t.Errorf("Core's next listener request came while it still held sockets of the answer before: %v", err)
			}
			return link.Bound{}, nil
		}
		down.Go(func() { o.Down(context.Background()) }) // pfB-DNS stops while Core still waits for this answer
		return link.Bound{Sockets: slices.Repeat([]link.Socket{{Kind: "udp", Addr: "127.0.0.1:53"}}, copies)},
			slices.Repeat([]*os.File{write}, copies)
	})
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil) })

	o.refresh(context.Background())
	down.Wait()

	if !asked {
		t.Fatal("the fake Outpost was never told that pfB-DNS stopped")
	}
}
