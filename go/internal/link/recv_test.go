package link

import (
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// A descriptor is close-on-exec from the moment it arrives. On FreeBSD the standard library's ReadMsgUnix marks it only
// after the receive, so a program forked in between would inherit it (#4445).
func TestADescriptorIsCloseOnExecOnArrival(t *testing.T) {
	outpost, core := coreEnd(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, _, err := core.WriteMsgUnix([]byte{1}, syscall.UnixRights(int(r.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	n, fds, err := recvmsg(outpost, make([]byte, 1), 1)
	if err != nil || n != 1 || len(fds) != 1 {
		t.Fatalf("recvmsg = %d bytes, fds %v, %v; want 1 byte and 1 fd", n, fds, err)
	}
	defer unix.Close(fds[0])
	flags, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("descriptor flags %#x on arrival, want close-on-exec", flags)
	}
}
