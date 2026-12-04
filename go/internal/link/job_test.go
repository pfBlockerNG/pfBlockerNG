package link

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// coreEnd is Core's end of a fresh link, as Core and its workers hold it, and the Outpost's end.
func coreEnd(t *testing.T) (outpost, core *net.UnixConn) {
	t.Helper()
	outpost, f, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outpost.Close() })
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return outpost, c.(*net.UnixConn)
}

func TestAJobRequestReachesTheOutpostWithItsDataAndFiles(t *testing.T) {
	outpost, core := coreEnd(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	want := Job{Name: "counters", Args: []string{"clearip", "cleardnsbl"}, Env: []string{"PFB_WHEN=pre"}}
	ctrl, err := Start(core, want, []*os.File{w})
	_ = w.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()

	got, theirs, files, err := ReadJob(outpost)
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("job = %+v, want %+v", got, want)
	}
	if len(files) != 1 {
		t.Fatalf("got %d files, want the 1 sent", len(files))
	}
	if _, err := files[0].Write([]byte("out")); err != nil {
		t.Fatal(err)
	}
	_ = files[0].Close()
	if b, _ := io.ReadAll(r); string(b) != "out" {
		t.Errorf("the job's file wrote %q to the pipe, want %q", b, "out")
	}

	// the control channel: TERM from Core, the outcome from the Outpost
	if _, err := ctrl.Write([]byte{Term}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(theirs, b[:]); err != nil || b[0] != Term {
		t.Errorf("the Outpost read %q, %v; want the TERM byte", b[:], err)
	}
	if err := json.NewEncoder(theirs).Encode(Outcome{Exit: 3}); err != nil {
		t.Fatal(err)
	}
	var out Outcome
	if err := json.NewDecoder(ctrl).Decode(&out); err != nil || out.Exit != 3 {
		t.Errorf("outcome = %+v, %v; want exit 3", out, err)
	}
}

func TestAMessageThatIsNoJobRequestIsSkipped(t *testing.T) {
	outpost, core := coreEnd(t)
	if _, _, err := core.WriteMsgUnix([]byte("not json"), nil, nil); err != nil {
		t.Fatal(err)
	}
	ctrl, err := Start(core, Job{Name: "metrics"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	got, theirs, _, err := ReadJob(outpost)
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	if got.Name != "metrics" {
		t.Errorf("job = %+v, want the metrics request after the junk", got)
	}
}

func TestTheOutpostReadsEOFOnceEveryHolderOfCoresEndHasClosedIt(t *testing.T) {
	outpost, core := coreEnd(t)
	worker, err := core.File() // a worker's inherited copy
	if err != nil {
		t.Fatal(err)
	}
	_ = core.Close()
	read := make(chan error, 1)
	go func() {
		_, _, _, err := ReadJob(outpost)
		read <- err
	}()
	wc, err := net.FileConn(worker)
	_ = worker.Close()
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := Start(wc.(*net.UnixConn), Job{Name: "apply"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	if err := <-read; err != nil {
		t.Fatalf("a worker's request after Core closed its end: %v, want it served", err)
	}
	_ = wc.Close()
	if _, _, _, err := ReadJob(outpost); !errors.Is(err, io.EOF) {
		t.Errorf("ReadJob after the last holder closed = %v, want io.EOF", err)
	}
}

// nextName is the name of the next request ReadJob returns on outpost, within a watchdog.
func nextName(t *testing.T, outpost *net.UnixConn) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		j, ctrl, files, err := ReadJob(outpost)
		if err == nil {
			_ = ctrl.Close()
			closeAll(files)
		}
		got <- j.Name
	}()
	select {
	case name := <-got:
		return name
	case <-time.After(5 * time.Second):
		t.Fatal("STUCK: no request was read within 5 s")
		return ""
	}
}

// sendMark sends a request's message with a control channel and returns Core's end of that channel.
func sendMark(t *testing.T, core *net.UnixConn) *os.File {
	t.Helper()
	fds, err := socketpair(syscall.SOCK_STREAM)
	if err != nil {
		t.Fatal(err)
	}
	mine, theirs := os.NewFile(uintptr(fds[0]), "mine"), os.NewFile(uintptr(fds[1]), "theirs")
	t.Cleanup(func() { _ = mine.Close() })
	defer theirs.Close()
	if _, _, err := core.WriteMsgUnix([]byte(jobMark), syscall.UnixRights(int(theirs.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	return mine
}

func TestASenderThatNeverWritesItsRequestHoldsTheOutpostOnlyUntilTheDeadline(t *testing.T) {
	old := bodyWait
	bodyWait = 200 * time.Millisecond
	t.Cleanup(func() { bodyWait = old })
	outpost, core := coreEnd(t)
	sendMark(t, core)
	ctrl, err := Start(core, Job{Name: "metrics"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	if name := nextName(t, outpost); name != "metrics" {
		t.Errorf("read %q, want the metrics request after the silent one", name)
	}
}

func TestARequestLongerThanTheCapIsSkippedUnread(t *testing.T) {
	outpost, core := coreEnd(t)
	mine := sendMark(t, core)
	if _, err := mine.Write([]byte{0xff, 0xff, 0xff, 0xff}); err != nil {
		t.Fatal(err)
	}
	ctrl, err := Start(core, Job{Name: "metrics"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	if name := nextName(t, outpost); name != "metrics" {
		t.Errorf("read %q, want the metrics request after the oversized one", name)
	}
}

func TestStartRefusesARequestOverTheCaps(t *testing.T) {
	_, core := coreEnd(t)
	refused := make(chan error, 1)
	go func() {
		_, err := Start(core, Job{Name: "hook", Env: []string{"PFB_X=" + strings.Repeat("x", maxJob)}}, nil)
		refused <- err
	}()
	select {
	case err := <-refused:
		if err == nil {
			t.Error("a request over maxJob was sent")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("STUCK: a request over maxJob was being sent to an Outpost that reads nothing")
	}
	files := make([]*os.File, maxFiles)
	for i := range files {
		files[i] = os.Stdin
	}
	if _, err := Start(core, Job{Name: "apply"}, files); err == nil {
		t.Errorf("a request with %d files was sent", len(files))
	}
}

// An Outpost that drops a request it received (no descriptors to spare, say) fails the sender at once, however large.
func TestStartFailsWhenTheOutpostDropsTheRequest(t *testing.T) {
	outpost, core := coreEnd(t)
	go func() {
		oob := make([]byte, syscall.CmsgSpace(4*maxFiles))
		_, oobn, _, _, err := outpost.ReadMsgUnix(make([]byte, 2), oob)
		if err != nil {
			return
		}
		cmsgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
		for _, m := range cmsgs {
			fds, _ := syscall.ParseUnixRights(&m)
			for _, fd := range fds {
				_ = syscall.Close(fd)
			}
		}
	}()
	done := make(chan error, 1)
	go func() {
		_, err := Start(core, Job{Name: "hook", Env: []string{"PFB_X=" + strings.Repeat("x", 900<<10)}}, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Start succeeded, want the dropped request's error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("STUCK: Start still blocked 5 s after the Outpost dropped the request")
	}
}
