package process

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
)

// onSocket makes this test process a Core whose Outpost, if any, listens at the path returned (#4759).
func onSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfbjobs") // short: a Unix socket's path is limited to about 100 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "jobs.sock")
	SetSocket(path)
	t.Cleanup(func() { SetSocket("") })
	return path
}

// silentOutpost listens at path with the shortest backlog there is, and accepts nothing: an Outpost that hangs.
func silentOutpost(t *testing.T, path string) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
}

// A command without an Outpost at the socket does not start, and its error names the socket; Core still counts as linked.
func TestACommandWithoutAnOutpostAtTheSocketDoesNotStart(t *testing.T) {
	path := onSocket(t)
	cmd := Command("outpost:metrics")
	WithLink(cmd)()
	if err := cmd.Run(); !errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), path) || cmd.Process != nil {
		t.Errorf("Run = %v, process %v; want nothing started and an error that names %s", err, cmd.Process, path)
	}
	if !Linked() {
		t.Error("Core is not linked while its Outpost is away")
	}
}

// A stand-in on a connection of its own hands the job the caller's descriptors, at the same places as on an inherited link, and
// closing Core's copy as soon as it started takes nothing from it.
func TestAJobOverTheSocketGetsTheCallersFiles(t *testing.T) {
	path := onSocket(t)
	outpost := linktest.Listen(t, path, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		if len(files) != 4 {
			return link.Outcome{Exit: 1}
		}
		_, _ = files[3].Write([]byte(j.Name + " " + strings.Join(j.Args, ",")))
		return link.Outcome{Exit: 7}
	}, nil)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cmd := Command("outpost:apply", "a", "b")
	cmd.ExtraFiles = []*os.File{w}
	done := WithLink(cmd)
	err = cmd.Start()
	done()
	_ = w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if code := exitCode(t, cmd.Wait()); code != 7 {
		t.Errorf("exit = %d, want the job's 7", code)
	}
	if b, _ := io.ReadAll(r); string(b) != "apply a,b" {
		t.Errorf("fd 3 got %q, want what the job wrote", b)
	}
	waitClosed(t, outpost)
}

// waitClosed waits until no process holds a connection to outpost.
func waitClosed(t *testing.T, outpost *linktest.Server) {
	t.Helper()
	for deadline := time.Now().Add(stuck); outpost.Open() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("STUCK: %d connections are still open", outpost.Open())
		}
	}
}

// A program that is not pfb-core gets no connection: none is made for it, so an Outpost that is away does not stop it either.
func TestAProgramNeedsNoOutpostAtTheSocket(t *testing.T) {
	onSocket(t)
	cmd := exec.Command("/bin/sh", "-c", "echo ${OUTPOST_LINK_FD-unset}")
	WithLink(cmd)()
	if out, err := cmd.Output(); err != nil || strings.TrimSpace(string(out)) != "unset" || len(cmd.ExtraFiles) != 0 {
		t.Errorf("the program saw %q, %v with %d extra files; want it run without a link", out, err, len(cmd.ExtraFiles))
	}
}

// An Outpost that hangs holds a request only until its context ends, and once its backlog is full the next one fails at once.
func TestAnOutpostThatHangsDoesNotHangCore(t *testing.T) {
	path := onSocket(t)
	silentOutpost(t, path)
	ask := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		answered := make(chan error, 1)
		go func() { _, err := Tables(ctx, []string{"counts"}, nil); answered <- err }()
		select {
		case err := <-answered:
			return err
		case <-time.After(stuck):
			t.Fatal("STUCK: the request outlives its context")
			return nil
		}
	}
	if err := ask(); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a request nobody reads = %v, want its context's end", err)
	}
	full := false
	for range 64 { // the kernel keeps a few connections more than the backlog asks for
		c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
		if err != nil {
			full = true
			break
		}
		defer c.Close()
	}
	if !full {
		t.Fatal("STUCK/ENVIRONMENT: the backlog did not fill")
	}
	if err := ask(); !errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), path) {
		t.Errorf("a request at a full backlog = %v, want it refused with %s named", err, path)
	}
}

// A request closes its connection with no collection run, whether it was answered or not.
func TestARequestOverTheSocketClosesItsConnection(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	path := onSocket(t)
	outpost := linktest.Listen(t, path, func(j link.Job, ctrl *net.UnixConn, _ []*os.File) link.Outcome {
		if j.Args[0] == "counts" {
			_ = link.WriteTables(ctrl, link.TablesAnswer{Counts: map[string]link.TableCount{"v4": {N: 3, Exists: true}}})
		}
		return link.Outcome{}
	}, nil)
	a, err := Tables(context.Background(), []string{"counts"}, nil)
	if err != nil || a.Counts["v4"].N != 3 {
		t.Errorf("Tables = %+v, %v; want the Outpost's answer", a, err)
	}
	if _, err := Tables(context.Background(), []string{"unanswered"}, nil); err == nil {
		t.Error("a request the Outpost hung up on succeeded")
	}
	waitClosed(t, outpost)
}
