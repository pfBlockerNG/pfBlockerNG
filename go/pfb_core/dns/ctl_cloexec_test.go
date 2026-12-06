package dns

import (
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// ctlPair is a connected control client and the server's input on the other end.
func ctlPair(t *testing.T) (client *net.UnixConn, in *ctlInput) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conns := [2]*net.UnixConn{}
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "ctl")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		conns[i] = c.(*net.UnixConn)
	}
	in = &ctlInput{conn: conns[0], oob: make([]byte, syscall.CmsgSpace(4*ctlRightsRoom))}
	t.Cleanup(in.closeRights)
	return conns[1], in
}

// Every descriptor a control client sends is close-on-exec from the moment it arrives, whichever read takes it: Core
// starts programs while a handler holds them, and a program started in between would inherit them (#4445).
func TestDescriptorsAControlClientSendsAreCloseOnExecOnArrival(t *testing.T) {
	for name, read := range map[string]func(in *ctlInput){
		"Read":               func(in *ctlInput) { _, _ = in.Read(make([]byte, 1)) },
		"emptyStatusRequest": func(in *ctlInput) { _ = in.emptyStatusRequest() },
	} {
		t.Run(name, func(t *testing.T) {
			client, in := ctlPair(t)
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			if _, _, err := client.WriteMsgUnix([]byte{'x'}, syscall.UnixRights(int(r.Fd())), nil); err != nil {
				t.Fatal(err)
			}
			read(in)
			if len(in.fds) != 1 {
				t.Fatalf("received %d descriptors, want 1", len(in.fds))
			}
			flags, err := unix.FcntlInt(uintptr(in.fds[0]), unix.F_GETFD, 0)
			if err != nil {
				t.Fatal(err)
			}
			if flags&unix.FD_CLOEXEC == 0 {
				t.Errorf("descriptor flags %#x on arrival, want close-on-exec", flags)
			}
		})
	}
}

// A client that closes its side before its whole request arrives ends the read with io.EOF, so the handler stops instead
// of reading the closed stream again until its deadline.
func TestAClientThatClosesBeforeItsRequestEndsTheReadWithEOF(t *testing.T) {
	client, in := ctlPair(t)
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := in.Read(make([]byte, 8)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("Read = %d, %v; want 0, io.EOF", n, err)
	}
}
