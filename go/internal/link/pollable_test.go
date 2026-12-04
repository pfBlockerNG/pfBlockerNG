package link

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// Handing a socket over leaves it as its server polls it (#4303): a listener that already serves keeps its deadlines. A
// descriptor put in blocking mode would keep its Accept in the kernel, past every deadline and every Close.
func TestHandingASocketOverLeavesItsServerPollable(t *testing.T) {
	outpost, core := coreEnd(t)
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	go func() {
		_, ctrl, _, err := ReadJob(outpost)
		if err == nil {
			_ = WriteBound(ctrl, Bound{Sockets: []Socket{{"tcp", ln.Addr().String()}}}, []*os.File{f})
			_ = ctrl.Close()
		}
	}()
	_, files, err := Ask(core, Listeners, time.Now().Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	closeAll(files)
	_ = ln.SetDeadline(time.Now().Add(50 * time.Millisecond))
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Accept = %v, want its deadline", err)
		}
	case <-time.After(10 * time.Second):
		if c, err := net.Dial("tcp", ln.Addr().String()); err == nil { // lets the Accept return, so the test can end
			defer c.Close()
		}
		t.Fatal("Accept ignored its deadline: handing the socket over put it in blocking mode")
	}
}
