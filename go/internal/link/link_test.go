package link

import (
	"bufio"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAConnectionHandedOverArrivesWithItsCallersUID(t *testing.T) {
	outpost, core, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer outpost.Close()
	ln, err := Listen(core, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	for _, uid := range []uint32{0, 1500} {
		mine, err := Dial(outpost, uid)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if have := got.(*Conn).UID(); have != uid {
			t.Errorf("uid = %d, want %d", have, uid)
		}
		if _, err := mine.Write([]byte("ping\n")); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(got).ReadString('\n')
		if err != nil || line != "ping\n" {
			t.Errorf("read %q, %v; want the bytes the caller's end wrote", line, err)
		}
		_ = mine.Close()
		_ = got.Close()
	}
}

func TestTheLinksEOFIsReportedOnceAndAcceptWaitsForClose(t *testing.T) {
	outpost, core, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	eof := make(chan struct{})
	ln, err := Listen(core, func() { close(eof) })
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		accepted <- err
	}()
	_ = outpost.Close()
	select {
	case <-eof:
	case <-time.After(5 * time.Second):
		t.Fatal("the link's EOF was not reported")
	}
	select {
	case err := <-accepted:
		t.Fatalf("Accept returned %v before Close: an http.Server would stop serving on its own", err)
	case <-time.After(100 * time.Millisecond):
	}
	_ = ln.Close()
	select {
	case err := <-accepted:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept after Close = %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
}

func TestAMessageWithoutAConnectionIsNotAccepted(t *testing.T) {
	outpost, core, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer outpost.Close()
	ln, err := Listen(core, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := outpost.Write([]byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	mine, err := Dial(outpost, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer mine.Close()
	got, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	if have := got.(*Conn).UID(); have != 7 {
		t.Errorf("uid = %d, want 7: a message with no fd must be skipped, never served", have)
	}
}

// The Outpost starts Core again while requests are handed over: no API connection may leak into the new Core, so both
// ends of a socketpair are close-on-exec from the moment it is made (SOCK_CLOEXEC).
func TestBothEndsOfALinkSocketpairAreCloseOnExecFromCreation(t *testing.T) {
	fds, err := socketpair(syscall.SOCK_STREAM)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		defer syscall.Close(fd)
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil {
			t.Fatal(err)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("fd %d flags %#x, want close-on-exec: a program started meanwhile would inherit it", fd, flags)
		}
	}
}
