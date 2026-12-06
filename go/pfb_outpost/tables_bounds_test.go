package main

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// ctrlPair is a request's control channel: the Outpost's end and Core's.
func ctrlPair(t *testing.T) (outpost, core *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "ctrl")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c.(*net.UnixConn)
	}
	return conn(fds[0]), conn(fds[1])
}

// A request Core gave up on (it hung up its control channel: its deadline passed, or the bouncer stopped) stops its pfctl
// runs, as Core's own cancel stopped them when Core ran pfctl, instead of holding every later request behind it.
func TestARequestCoreHungUpOnStopsItsPfctlRuns(t *testing.T) {
	p, _ := newFakeTables(t)
	started, stopped := make(chan struct{}), make(chan error, 1)
	p.run = func(ctx context.Context, args ...string) ([]byte, error) {
		close(started)
		select {
		case <-ctx.Done():
			stopped <- nil
		case <-time.After(10 * time.Second):
			stopped <- errors.New("the pfctl run was not stopped within 10 s of Core hanging up")
		}
		return nil, errors.New("killed")
	}
	outpost, core := ctrlPair(t)
	answered := make(chan struct{})
	go func() {
		answerTables(link.Job{Name: link.Tables, Args: []string{"counts"}}, outpost, nil, p, t.Logf)
		close(answered)
	}()
	<-started
	_ = core.Close()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	<-answered // it logs its failed answer through t.Logf: not after the test ends
}

// A refusal names the value it refused in a few bytes, however long the line: an answer stays small.
func TestARefusalQuotesAtMostTheStartOfALine(t *testing.T) {
	p, _ := newFakeTables(t)
	long := strings.Repeat("x", 1<<20)
	for _, args := range [][]string{{"replace", "v4"}, {"patch", "v4"}, {"kill"}} {
		a := ask(t, p, text(long+"\n"), args...)
		if !strings.HasPrefix(a.Err, "refused: ") || len(a.Err) > 256 {
			t.Errorf("%q with a 1 MiB line: answer of %d bytes (%.80q...); want a refusal under 256 bytes", args, len(a.Err), a.Err)
		}
	}
}

// Reading a list costs about the list itself: a list of empty lines, inside the cap, is refused without the Outpost
// allocating a slice of all its lines first.
func TestAListOfEmptyLinesIsRefusedWithoutSplittingItWhole(t *testing.T) {
	p, f := newFakeTables(t)
	content := strings.Repeat("\n", 4<<20)
	for _, args := range [][]string{{"replace", "v4"}, {"patch", "v4"}, {"kill"}} {
		files := list(t, content)
		job := link.Job{Name: link.Tables, Args: append(args, strconv.Itoa(len(content)))}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		a := p.serve(context.Background(), job, files)
		runtime.ReadMemStats(&after)
		if !strings.HasPrefix(a.Err, "refused: ") {
			t.Fatalf("%q of empty lines: answer %+v; want it refused", args, a)
		}
		if got := after.TotalAlloc - before.TotalAlloc; got > uint64(3*len(content)) {
			t.Errorf("%q of %d bytes allocated %d bytes; want under %d", args, len(content), got, 3*len(content))
		}
	}
	if got := callStrings(f.takeCalls()); len(got) != 0 {
		t.Fatalf("refused lists ran pfctl: %q", got)
	}
}

// A kill Core gave up on stops at the next address: it neither runs pfctl for the rest nor joins an error for each.
func TestAKillStopsAtItsContextsEnd(t *testing.T) {
	p, f := newFakeTables(t)
	var b strings.Builder
	for i := range 200 {
		addr := "198.51.100." + strconv.Itoa(i%250)
		f.states += "vtnet0 tcp 192.168.1.1:22 <- " + addr + ":50122       ESTABLISHED:ESTABLISHED\n"
		b.WriteString(addr + "\n")
	}
	ctx, cancel := context.WithCancel(context.Background())
	kills := 0
	p.run = func(c context.Context, args ...string) ([]byte, error) {
		if args[0] == "-k" {
			if kills++; kills == 1 {
				cancel()
			}
			if c.Err() != nil {
				return nil, c.Err()
			}
		}
		return f.run(c, args...)
	}
	content := b.String()
	a := p.serve(ctx, link.Job{Name: link.Tables, Args: []string{"kill", strconv.Itoa(len(content))}}, list(t, content))
	if kills > 2 || len(a.Err) > 256 {
		t.Fatalf("a kill cancelled at its first address ran %d kills and answered %d bytes; want at most 2 and a short error", kills, len(a.Err))
	}
}
