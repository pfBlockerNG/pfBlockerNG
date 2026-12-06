package link

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// seen is a tables request as the Outpost read it, with its list.
type seen struct {
	job  Job
	list []byte
	err  error
}

// outpostTables reads the next request on outpost, its list when it has one, and answers it with answer.
func outpostTables(t *testing.T, outpost *net.UnixConn, answer TablesAnswer) <-chan seen {
	t.Helper()
	got := make(chan seen, 1)
	go func() {
		j, ctrl, files, err := ReadJob(outpost)
		if err != nil {
			got <- seen{err: err}
			return
		}
		defer ctrl.Close()
		defer closeAll(files)
		s := seen{job: j}
		if len(files) == 1 && len(j.Args) > 0 {
			s.list, s.err = ReadList(files[0], j.Args[len(j.Args)-1])
		}
		if err := WriteTables(ctrl, answer); err != nil && s.err == nil {
			s.err = err
		}
		got <- s
	}()
	return got
}

func waitSeen(t *testing.T, got <-chan seen) seen {
	t.Helper()
	select {
	case s := <-got:
		return s
	case <-time.After(time.Minute):
		t.Fatal("STUCK/ENVIRONMENT: the Outpost side read no tables request within a minute")
		return seen{}
	}
}

// A request's address list reaches the Outpost as fd 0, whole, its size the request's last argument; the Outpost's answer, as
// length-prefixed JSON on the control channel, comes back to Core.
func TestATablesRequestCarriesItsListAndGetsItsAnswer(t *testing.T) {
	outpost, core := coreEnd(t)
	list := []byte(strings.Repeat("198.51.100.10\n", 20000)) // past a pipe's buffer: written while the Outpost reads
	want := TablesAnswer{Counts: map[string]TableCount{"v4": {N: 3, Exists: true}, "v6": {}}}
	got := outpostTables(t, outpost, want)
	answer, err := AskTables(context.Background(), core, []string{"replace", "v4"}, list)
	if err != nil {
		t.Fatalf("AskTables = %v; want the answer", err)
	}
	s := waitSeen(t, got)
	if !reflect.DeepEqual(answer, want) {
		t.Errorf("answer = %+v; want %+v", answer, want)
	}
	if wantArgs := []string{"replace", "v4", strconv.Itoa(len(list))}; s.job.Name != Tables || !slices.Equal(s.job.Args, wantArgs) {
		t.Errorf("request = %+v; want the %s job with args %q", s.job, Tables, wantArgs)
	}
	if s.err != nil || string(s.list) != string(list) {
		t.Errorf("the Outpost read %d bytes of the list (%v); want all %d", len(s.list), s.err, len(list))
	}
}

// A request without a list carries no descriptor and no size.
func TestATablesRequestWithoutAListCarriesNone(t *testing.T) {
	outpost, core := coreEnd(t)
	got := outpostTables(t, outpost, TablesAnswer{})
	if _, err := AskTables(context.Background(), core, []string{"counts"}, nil); err != nil {
		t.Fatalf("AskTables = %v", err)
	}
	if s := waitSeen(t, got); !slices.Equal(s.job.Args, []string{"counts"}) || s.list != nil {
		t.Errorf("request = %+v with list %q; want counts alone", s.job, s.list)
	}
}

// The Outpost's refusal or failure reaches Core as the request's error.
func TestARefusedTablesRequestIsAnError(t *testing.T) {
	outpost, core := coreEnd(t)
	got := outpostTables(t, outpost, TablesAnswer{Err: "refused: no family is named \"v5\""})
	_, err := AskTables(context.Background(), core, []string{"ensure", "v5"}, nil)
	if err == nil || !strings.Contains(err.Error(), `no family is named "v5"`) {
		t.Fatalf("AskTables = %v; want the Outpost's refusal", err)
	}
	waitSeen(t, got)
}

// listOf sends a request whose fd 0 is a pipe that Core fills with write and closes when close is set, and returns the
// descriptor the Outpost received for it.
func listOf(t *testing.T, write string, close bool) *os.File {
	t.Helper()
	outpost, core := coreEnd(t)
	fds, err := socketpair(syscall.SOCK_STREAM)
	if err != nil {
		t.Fatal(err)
	}
	r, w := os.NewFile(uintptr(fds[1]), "list"), os.NewFile(uintptr(fds[0]), "list")
	t.Cleanup(func() { _ = w.Close() })
	ctrl, err := Start(core, Job{Name: Tables, Args: []string{"replace", "v4", "10"}}, []*os.File{r})
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })
	if _, err := w.WriteString(write); err != nil {
		t.Fatal(err)
	}
	if close {
		_ = w.Close()
	}
	_, theirs, files, err := ReadJob(outpost)
	if err != nil || len(files) != 1 {
		t.Fatalf("ReadJob = %d files, %v; want the list's", len(files), err)
	}
	t.Cleanup(func() { _ = theirs.Close(); closeAll(files) })
	return files[0]
}

// A list larger than the cap is refused before any of it is read.
func TestAListOverTheCapIsRefusedUnread(t *testing.T) {
	f := listOf(t, "192.0.2.1\n", true)
	if list, err := ReadList(f, strconv.Itoa(MaxTableList+1)); err == nil {
		t.Fatalf("ReadList over the cap = %d bytes, nil; want it refused", len(list))
	}
	var b [10]byte
	if n, _ := f.Read(b[:]); n != 10 {
		t.Errorf("the refusal read %d bytes of the list; want none", 10-n)
	}
	for _, size := range []string{"", "-1", "ten"} {
		if _, err := ReadList(f, size); err == nil {
			t.Errorf("ReadList with size %q = nil; want it refused", size)
		}
	}
}

// A stalled list is refused by its deadline and a cut-off one by its early end, each read through the descriptor Core sent:
// never because that descriptor, which Start left in blocking mode, takes no deadline.
func TestAListIsRefusedForItsOwnReason(t *testing.T) {
	old := listWait
	listWait = 100 * time.Millisecond
	t.Cleanup(func() { listWait = old })
	if _, err := ReadList(listOf(t, "192.0.2", false), "10"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("ReadList of a stalled list = %v; want the deadline", err)
	}
	if _, err := ReadList(listOf(t, "192.0", true), "10"); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadList of a cut-off list = %v; want its early end", err)
	}
}

// Core waits for an answer only until its context ends.
func TestAskTablesEndsWithItsContext(t *testing.T) {
	outpost, core := coreEnd(t)
	release := make(chan struct{})
	defer close(release)
	go func() { // reads the request, never answers
		if _, ctrl, files, err := ReadJob(outpost); err == nil {
			<-release
			_ = ctrl.Close()
			closeAll(files)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := AskTables(ctx, core, []string{"counts"}, nil); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AskTables past its deadline = %v; want %v", err, context.DeadlineExceeded)
		}
	case <-time.After(time.Minute):
		t.Fatal("STUCK: AskTables still waits a minute past its context")
	}
}

// A request whose context has already ended is not sent: the Outpost runs no pfctl for a caller that stopped waiting.
func TestAskTablesSendsNothingOnAnEndedContext(t *testing.T) {
	outpost, core := coreEnd(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := AskTables(ctx, core, []string{"ensure", "v4"}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("AskTables on an ended context = %v; want %v", err, context.Canceled)
	}
	if err := outpost.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if j, _, _, err := ReadJob(outpost); err == nil {
		t.Fatalf("the Outpost read %+v; want no request", j)
	}
}
