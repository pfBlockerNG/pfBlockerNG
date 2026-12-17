//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// readWait fails a read of an answer that never comes; it decides no result.
const readWait = time.Minute

// readAnswer reads a tables answer from its control channel: its length, then its JSON. A read stuck for readWait fails.
func readAnswer(ctrl *net.UnixConn) (link.TablesAnswer, error) {
	_ = ctrl.SetReadDeadline(time.Now().Add(readWait))
	var size [4]byte
	if _, err := io.ReadFull(ctrl, size[:]); err != nil {
		return link.TablesAnswer{}, err
	}
	body := make([]byte, binary.BigEndian.Uint32(size[:]))
	if _, err := io.ReadFull(ctrl, body); err != nil {
		return link.TablesAnswer{}, err
	}
	var a link.TablesAnswer
	err := json.Unmarshal(body, &a)
	return a, err
}

// probe sends a job no Outpost knows on c and waits for its refusal: every request sent on c before it has been read, and
// queued if it waits its turn.
func probe(t *testing.T, c *net.UnixConn) {
	t.Helper()
	ctrl, err := link.Start(c, link.Job{Name: "nosuchjob"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetReadDeadline(time.Now().Add(readWait))
	var o link.Outcome
	if err := json.NewDecoder(ctrl).Decode(&o); err != nil || o.Exit != 126 {
		t.Fatalf("the probe job = %+v, %v; want it refused", o, err)
	}
}

// await waits for a request's step, failing at once with the request's result when the request ends first.
func await(t *testing.T, step <-chan struct{}, result <-chan error, what string) {
	t.Helper()
	select {
	case <-step:
	case err := <-result:
		t.Fatalf("the request ended (%v) before %s", err, what)
	}
}

// lockIsFree reports whether the set lock of dir can be taken now, and releases it.
func lockIsFree(t *testing.T, dir string) bool {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
}

// nft runs before the file is written: a refill nft fails leaves the file as it was, so counts still answers the old
// entries and Core's reconcile, seeing them differ from its own, replaces the set again.
func TestAFailedRefillLeavesTheFileAndItsCountAsTheyWere(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.7\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	nft.mu.Lock()
	nft.out, nft.err = "Error: Could not process rule: Cannot allocate memory\n", errors.New("exit status 1")
	nft.mu.Unlock()
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.8\n198.51.100.7\n")); err == nil || !strings.Contains(err.Error(), "Cannot allocate memory") {
		t.Fatalf("replace nft fails = %v; want nft's error", err)
	}
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != "192.0.2.7\n" {
		t.Fatalf("the file after a failed refill = %q; want the old body", got)
	}
	nft.mu.Lock()
	nft.out, nft.err = "", nil
	nft.mu.Unlock()
	a, err := askFor(t, dial, []string{"counts"}, nil)
	if err != nil || a.Counts["v4"].N != 1 {
		t.Fatalf("counts after a failed refill = %+v, %v; want the old entry count, 1", a, err)
	}
}

// A refill of the body the last one wrote runs nft again, since the kernel's set may have lost it; only when that refill
// found the set missing is it answered at once: the platform fills the set from the file.
func TestAnIdenticalBodyIsRefilledAgainUnlessItsSetWasMissing(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	for range 2 {
		if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.7\n")); err != nil {
			t.Fatalf("replace = %v", err)
		}
	}
	if got := len(nft.ran()); got != 2 {
		t.Fatalf("two identical replaces of a set nft holds ran nft %d times; want twice", got)
	}
	nft.mu.Lock()
	nft.out, nft.err = "Error: No such file or directory\n", errors.New("exit status 1")
	nft.mu.Unlock()
	for range 2 {
		if err := ask(t, dial, []string{"replace", "v4"}, []byte("198.51.100.7\n")); err != nil {
			t.Fatalf("replace of a missing set = %v", err)
		}
	}
	if got := len(nft.ran()); got != 3 {
		t.Fatalf("two identical replaces of a missing set ran nft %d times in all; want 3: the second is answered at once", got)
	}
	fresh, freshNft := newTestServer(t, dir)
	if err := ask(t, listening(t, fresh), []string{"replace", "v4"}, []byte("198.51.100.7\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if got := len(freshNft.ran()); got != 1 {
		t.Fatalf("a fresh Outpost ran nft %d times; want once", got)
	}
}

// A patch checks the lines it keeps from the file too: a file that does not read refuses the patch, and nothing changes.
func TestAPatchOfAFileThatDoesNotReadChangesNothing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "crowdsec_v4"), []byte("192.0.2.1\nnot an address\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, nft := newTestServer(t, dir)
	if err := ask(t, listening(t, s), []string{"patch", "v4"}, []byte("+198.51.100.7\n")); err == nil {
		t.Fatal("a patch of a file that does not read ended well")
	}
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != "192.0.2.1\nnot an address\n" {
		t.Fatalf("the file = %q; want it unchanged", got)
	}
	if got := nft.ran(); len(got) > 0 {
		t.Fatalf("the refused patch ran nft: %q", got)
	}
}

// Core hanging up a request that waits for the set lock ends it: it writes no file and runs no nft, and the next request
// runs without waiting for the lock.
func TestAHangUpWhileWaitingForTheLockChangesNothing(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	waiting := make(chan struct{}, 1)
	s.waiting = func() {
		select {
		case waiting <- struct{}{}:
		default:
		}
	}
	dial := listening(t, s)
	holdLock(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, gone := dial(), make(chan error, 1)
	go func() {
		_, err := link.AskTables(ctx, c, []string{"replace", "v4"}, []byte("192.0.2.7\n"))
		gone <- err
	}()
	await(t, waiting, gone, "it waited for the lock")
	cancel() // Core gives up: AskTables closes the control channel
	<-gone
	if _, err := askFor(t, dial, []string{"counts"}, nil); err != nil { // runs only once the abandoned request ended
		t.Fatalf("counts = %v", err)
	}
	if _, ok := fileOf(t, dir, "crowdsec_v4"); ok {
		t.Fatal("the abandoned replace wrote the file")
	}
	if got := nft.ran(); len(got) > 0 {
		t.Fatalf("the abandoned replace ran nft: %q", got)
	}
}

// Core hanging up a request whose nft is running kills that nft: the request ends, writes no file, and releases the lock.
func TestAHangUpKillsARunningNftAndReleasesTheLock(t *testing.T) {
	dir, bin := t.TempDir(), t.TempDir()
	started := filepath.Join(bin, "started")
	if err := syscall.Mkfifo(started, 0o600); err != nil {
		t.Fatal(err)
	}
	nftPath := filepath.Join(bin, "nft")
	// a refill that never returns: it says it started, then sleeps; a listing ends at once
	script := "#!/bin/sh\n[ \"$1\" = -f ] || exit 0\ncat >/dev/null\necho started > '" + started + "'\nexec sleep 3600\n"
	if err := os.WriteFile(nftPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := newServer(dir, "inet andaru", coreUID, runNft(nftPath), t.Logf)
	s.peerUID = func(*net.UnixConn) (uint32, error) { return coreUID, nil }
	dial := listening(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, gone := dial(), make(chan error, 1)
	go func() {
		_, err := link.AskTables(ctx, c, []string{"replace", "v4"}, []byte("192.0.2.7\n"))
		gone <- err
	}()
	running := make(chan struct{})
	go func() {
		if _, err := os.ReadFile(started); err == nil { // blocks until nft opens the fifo, or the cleanup does
			close(running)
		}
	}()
	t.Cleanup(func() { // a writer that does not wait: unblocks the read above when nft never ran
		if f, err := os.OpenFile(started, os.O_RDWR, 0); err == nil {
			_ = f.Close()
		}
	})
	await(t, running, gone, "its nft ran")
	cancel()
	<-gone
	if _, err := askFor(t, dial, []string{"counts"}, nil); err != nil { // runs only once the abandoned request ended
		t.Fatalf("counts = %v", err)
	}
	if !lockIsFree(t, dir) {
		t.Fatal("the set lock is still held after the abandoned refill ended")
	}
	if _, ok := fileOf(t, dir, "crowdsec_v4"); ok {
		t.Fatal("the abandoned refill wrote the file")
	}
}

// A request Core hung up before its turn never runs, whether or not the hang-up was noticed while it waited: Core sends its
// next call (the flush after the bouncer stops) only once it closed the one before, and the flush must stay the last word.
func TestARequestCoreHungUpBeforeItsTurnNeverRuns(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	s.watch = func(*net.UnixConn, context.CancelFunc) {} // the hang-up is not noticed while the request runs
	inNft, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	nft.before = func(args []string) {
		if args[0] == "-f" {
			once.Do(func() { close(inNft); <-release })
		}
	}
	dial := listening(t, s)
	first, firstConn := make(chan error, 1), dial()
	go func() {
		_, err := link.AskTables(context.Background(), firstConn, []string{"replace", "v4"}, []byte("192.0.2.7\n"))
		first <- err
	}()
	await(t, inNft, first, "its nft ran")
	c := dial()
	body := "198.51.100.66\n"
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	list, mine := os.NewFile(uintptr(fds[0]), "list"), os.NewFile(uintptr(fds[1]), "list")
	if _, err := mine.WriteString(body); err != nil {
		t.Fatal(err)
	}
	_ = mine.Close()
	abandoned, err := link.Start(c, link.Job{Name: link.Tables, Args: []string{"replace", "v4", strconv.Itoa(len(body))}}, []*os.File{list})
	_ = list.Close()
	if err != nil {
		t.Fatal(err)
	}
	_ = abandoned.Close() // Core gives up on the replace before its turn
	ctrl, err := link.Start(c, link.Job{Name: link.Tables, Args: []string{"counts"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	probe(t, c) // the abandoned replace and counts are read and queued
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("replace = %v", err)
	}
	if a, err := readAnswer(ctrl); err != nil || a.Err != "" { // runs only once the abandoned request ended
		t.Fatalf("counts = %+v, %v", a, err)
	}
	for _, script := range nft.ran() {
		if strings.Contains(script, "198.51.100.66") {
			t.Fatalf("nft ran the replace Core hung up before its turn: %q", script)
		}
	}
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != "192.0.2.7\n" {
		t.Fatalf("the file = %q; want the first replace's body", got)
	}
}

// Requests run one at a time, in arrival order: counts sent while a refill is in nft waits for it, then answers the new
// file.
func TestCountsSentDuringARefillRunsAfterIt(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	inNft, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	nft.before = func(args []string) {
		if args[0] == "-f" {
			once.Do(func() { close(inNft); <-release })
		}
	}
	dial := listening(t, s)
	c := dial()
	replaced := make(chan error, 1)
	go func() {
		_, err := link.AskTables(context.Background(), c, []string{"replace", "v4"}, []byte("192.0.2.7\n"))
		replaced <- err
	}()
	await(t, inNft, replaced, "its nft ran")
	ctrl, err := link.Start(c, link.Job{Name: link.Tables, Args: []string{"counts"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	counted := make(chan link.TablesAnswer, 1)
	go func() {
		a, err := readAnswer(ctrl)
		if err != nil {
			a.Err = err.Error()
		}
		counted <- a
	}()
	probe(t, c) // counts is read and queued
	select {
	case a := <-counted:
		t.Fatalf("counts answered %+v while the refill before it was in nft", a)
	default:
	}
	nft.mu.Lock()
	listed := len(nft.lists)
	nft.mu.Unlock()
	if listed > 0 {
		t.Fatal("counts listed the sets while the refill before it was in nft")
	}
	close(release)
	if err := <-replaced; err != nil {
		t.Fatalf("replace = %v", err)
	}
	if a := <-counted; a.Err != "" || a.Counts["v4"].N != 1 {
		t.Fatalf("counts = %+v; want the refill's one entry", a)
	}
}

// A tables request that carries an environment is refused.
func TestATablesRequestWithAnEnvironmentIsRefused(t *testing.T) {
	s, _ := newTestServer(t, t.TempDir())
	ctrl, err := link.Start(listening(t, s)(), link.Job{Name: link.Tables, Args: []string{"counts"}, Env: []string{"PFB_X=1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	if a, err := readAnswer(ctrl); err != nil || !strings.HasPrefix(a.Err, "refused: ") {
		t.Fatalf("tables with an environment = %+v, %v; want it refused", a, err)
	}
}
