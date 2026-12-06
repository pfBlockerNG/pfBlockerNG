package peercred

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The kernel's credential of the peer, as the platform gives it: SO_PEERCRED on Linux, LOCAL_PEERCRED on FreeBSD.
func TestUIDIsTheKernelsCredentialOfTheConnectingProcess(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "freebsd" {
		t.Skipf("no peer credential call for %s", runtime.GOOS)
	}
	path := filepath.Join(t.TempDir(), "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan *net.UnixConn, 1)
	go func() { c, _ := ln.AcceptUnix(); accepted <- c }()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()
	uid, err := UID(server)
	if err != nil || int(uid) != os.Geteuid() {
		t.Fatalf("UID = %d, %v; want %d, nil", uid, err, os.Geteuid())
	}
}
