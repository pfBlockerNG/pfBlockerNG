package link

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"testing"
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
