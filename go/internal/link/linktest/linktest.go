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
// it hands over; nil holds none. serve answers a platform or a tables request (link.Platform, link.Tables) itself, on ctrl.
// The test closes both ends when it ends.
func Outpost(t testing.TB, serve func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome,
	listeners func(name string) (link.Bound, []*os.File)) *os.File {
	t.Helper()
	outpost, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Close(); _ = outpost.Close() })
	go answer(outpost, new(sync.Mutex), serve, listeners, func() {})
	return core
}

// Server is a fake Outpost that listens for Core on a Unix socket (#4759).
type Server struct {
	ln      *net.UnixListener
	mu      sync.Mutex
	conns   map[*net.UnixConn]bool // every connection until its requests are answered
	held    map[*net.UnixConn]bool // every connection until the last holder of Core's end closed it
	stopped bool
}

// Listen is Outpost for a Core that connects to the SOCK_SEQPACKET socket at path. The test stops it when it ends.
func Listen(t testing.TB, path string, serve func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome,
	listeners func(name string) (link.Bound, []*os.File)) *Server {
	t.Helper()
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ln: ln, conns: map[*net.UnixConn]bool{}, held: map[*net.UnixConn]bool{}}
	t.Cleanup(s.Stop)
	var answering sync.Mutex
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.stopped {
				_ = c.Close()
			}
			s.conns[c], s.held[c] = true, true
			s.mu.Unlock()
			go func() {
				answer(c, &answering, serve, listeners, func() {
					s.mu.Lock()
					delete(s.held, c)
					s.mu.Unlock()
				})
				_ = c.Close()
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
			}()
		}
	}()
	return s
}

// Open is how many of the connections accepted some process still holds, or whose requests are still being answered: at 0,
// the Outpost has seen and answered every request. It waits for the handlers of requests still under way, so a test must not
// wait for 0 while a job it holds is blocked.
func (s *Server) Open() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// Held is how many of the connections accepted some process still holds, whatever their jobs are doing. After Stop it counts
// none: the read error Stop causes ends each.
func (s *Server) Held() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.held)
}

// Stop is the Outpost going away: its socket and its end of every connection close; a job under way goes on.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	_ = s.ln.Close()
	for c := range s.conns {
		_ = c.Close()
	}
}

// answer serves the requests that arrive on outpost until the last holder of the other end closed it, and returns once each
// request it read is answered, so a test that saw it return has seen every request. closed runs once that other end is
// closed. answering is one for all the connections of an Outpost.
func answer(outpost *net.UnixConn, answering *sync.Mutex, serve func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome,
	listeners func(name string) (link.Bound, []*os.File), closed func()) {
	var jobs sync.WaitGroup
	defer jobs.Wait()
	for {
		j, ctrl, files, err := link.ReadJob(outpost)
		if err != nil {
			closed()
			return
		}
		jobs.Go(func() {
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
			for _, f := range files {
				_ = f.Close()
			}
			if j.Name == link.Platform || j.Name == link.Neighbours || j.Name == link.Tables {
				return
			}
			_ = json.NewEncoder(ctrl).Encode(o)
		})
	}
}
