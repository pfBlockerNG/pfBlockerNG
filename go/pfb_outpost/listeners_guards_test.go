package main

import (
	"fmt"
	"strings"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// The SPOA engine has no authentication: the Outpost binds it on loopback only, and refuses any other address.
func TestTheSPOAListenerIsRefusedOffLoopback(t *testing.T) {
	l := newTestListeners(t, &fakePlatform{mode: "unbound", port: freeport.Get(t)})
	spec := fmt.Sprintf("0.0.0.0:%d", freeport.Get(t))
	f, err := l.bindSPOA(spec)
	if err == nil {
		_ = f.Close()
		t.Fatalf("SPOA on %s was bound, want it refused as no loopback address", spec)
	}
	if !strings.Contains(err.Error(), "no loopback") {
		t.Errorf("SPOA on %s: %v, want it refused as no loopback address", spec, err)
	}
}

// The Outpost starts programs while it hands sockets over: each copy it hands over is close-on-exec, so no program inherits it.
func TestTheSocketsHandedOverAreCloseOnExec(t *testing.T) {
	l := newTestListeners(t, &fakePlatform{mode: "unbound", port: freeport.Get(t)})
	b, files, _ := l.ask(link.ListenersUp)
	if len(files) == 0 {
		t.Fatalf("the Outpost handed over nothing: %+v", b)
	}
	for i, f := range files {
		fd, err := link.FD(f)
		if err != nil {
			t.Fatal(err)
		}
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
		if errno != 0 {
			t.Fatal(errno)
		}
		if flags&syscall.FD_CLOEXEC == 0 {
			t.Errorf("%s %s: descriptor flags %#x, want close-on-exec", b.Sockets[i].Kind, b.Sockets[i].Addr, flags)
		}
		_ = f.Close()
	}
}
