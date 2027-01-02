package update

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

const (
	workerArg       = "--update-worker"
	holdArg         = "--update-hold"
	workerGCPercent = 25 // keeps worker GC slack bounded instead of doubling the live build heap (issue #6888)
)

// TuneWorkerMemory bounds GC headroom in the short-lived Update worker subprocess so large DNSBL builds do not
// overshoot live heap by 2x. Respects operator-supplied GOMEMLIMIT and GOGC environment variables; never called in Core.
func TuneWorkerMemory() {
	tuneWorkerMemory(os.Getenv, decider.TotalRAM, debug.SetMemoryLimit, debug.SetGCPercent)
}

func tuneWorkerMemory(
	getenv func(string) string,
	totalRAM func() (uint64, bool),
	setMemoryLimit func(int64) int64,
	setGCPercent func(int) int,
) {
	if getenv("GOMEMLIMIT") == "" {
		if total, ok := totalRAM(); ok {
			if budget := decider.ReloadRAMBudget(total); budget > 0 {
				setMemoryLimit(int64(min(budget, uint64(math.MaxInt64))))
			}
		}
	}
	if getenv("GOGC") == "" {
		setGCPercent(workerGCPercent)
	}
}

const workerVersion = 1
const maxWorkerState = 4 << 20 // request plus bounded result and private disposition

// briefHold bounds the wait for a holder of the lifetime lock that is no running Update: a View or a recovery that reads the
// receipt, a worker about to exit, a child that Core forked and that has not started its program yet.
const briefHold = time.Second

// workerState is private to this binary; the nonce pairs admission and completion, never a PID.
type workerState struct {
	Version     int              `json:"version"`
	Nonce       string           `json:"nonce"`
	Path        string           `json:"path"`
	Request     Request          `json:"request"`
	StartedAt   int64            `json:"startedAt"`
	LogGen      int64            `json:"logGen,omitempty"`
	Occurrences map[string]int64 `json:"occurrences,omitempty"`
	Settled     bool             `json:"settled,omitempty"`
	FinishedAt  *int64           `json:"finishedAt,omitempty"`
	ExitCode    *int             `json:"exitCode,omitempty"`
	Signal      int              `json:"signal,omitempty"`
	CoreDumped  bool             `json:"coreDumped,omitempty"`
	Failure     string           `json:"failure,omitempty"`
	Result      Result           `json:"result"`
	Loop        *Loop            `json:"loop,omitempty"` // absent: the program runs, as before the loop
}

type workerObservation struct {
	state   *workerState
	running bool
}

func init() {
	if len(os.Args) == 3 && os.Args[1] == workerArg {
		os.Exit(runWorker(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == holdArg {
		os.Exit(runHold(os.Args[2]))
	}
}

// operationFile refuses symlinks, devices, FIFOs and shared/foreign files before any IO. A file opened only to be read may
// have no name left: a worker replaces its status by a rename, which can come between the open and the check. The open
// file still holds the complete old status. A lock file without a name is refused: another process would lock the new one.
func operationFile(path string, flags int) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		replaced := ok && st.Nlink == 0 && flags == syscall.O_RDONLY
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 && !replaced {
			err = fmt.Errorf("%s is not a private owned regular file", path)
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func operationLock(logPath string) (*os.File, error) {
	absolute, err := filepath.Abs(logPath)
	if err != nil || absolute != logPath {
		return nil, fmt.Errorf("the operation log must be an absolute path")
	}
	dir := filepath.Dir(logPath)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return nil, fmt.Errorf("the operation directory is not a real directory: %s", dir)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm()&0o027 != 0 || !ok || st.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("the operation directory is not private and owned: %s", dir)
	}
	lock, err := operationFile(logPath+".lock", syscall.O_RDWR|syscall.O_CREAT)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrRunning
		}
		return nil, err
	}
	return lock, nil
}

// replaceRegular puts a new empty inode at path. A descriptor opened before the
// replacement keeps the old inode, so a live program cannot write the next admission.
func replaceRegular(path string) (*os.File, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".replace-*")
	if err != nil {
		return nil, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}

func readWorkerState(path string) (workerState, error) {
	f, err := operationFile(path, syscall.O_RDONLY)
	if err != nil {
		return workerState{}, err
	}
	defer f.Close()
	return decodeWorkerState(f)
}

func noWorkerState(logPath string) error {
	for _, suffix := range []string{".request", ".result"} {
		f, err := operationFile(logPath+suffix, syscall.O_RDONLY)
		if err == nil {
			f.Close()
			return fmt.Errorf("%s exists without worker status", logPath+suffix)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// observeWorker derives presentation from the validated receipt and lifetime lock without changing either.
func observeWorker(logPath string) (workerObservation, error) {
	lock, err := operationLock(logPath)
	if errors.Is(err, ErrRunning) {
		state, readErr := readWorkerState(logPath + ".status")
		if readErr != nil {
			return workerObservation{}, fmt.Errorf("the running Update has no usable worker status: %w", readErr)
		}
		// an unrecorded finished receipt is a worker still exiting; a recorded one is the previous Update while another
		// holder (an admission before its worker publishes, a recovery) has the lock
		return workerObservation{state: &state, running: state.FinishedAt == nil || !state.Settled}, nil
	}
	if err != nil {
		return workerObservation{}, err
	}
	defer lock.Close()
	return observeReceipt(logPath)
}

// observeReceipt reads the receipt of an Update that holds no lifetime lock, as the holder of that lock.
func observeReceipt(logPath string) (workerObservation, error) {
	state, err := readWorkerState(logPath + ".status")
	if errors.Is(err, os.ErrNotExist) {
		return workerObservation{}, noWorkerState(logPath)
	}
	if err != nil {
		return workerObservation{}, err
	}
	if state.FinishedAt == nil {
		return workerObservation{}, fmt.Errorf("the worker released its lifetime lock without publishing completion: %w", ErrRecoveryRequired)
	}
	if !state.Settled {
		return workerObservation{}, fmt.Errorf("the worker completion is waiting to be reconciled: %w", ErrRecoveryRequired)
	}
	return workerObservation{state: &state}, nil
}

func decodeWorkerState(r io.Reader) (workerState, error) {
	var state workerState
	body, err := io.ReadAll(io.LimitReader(r, maxWorkerState+1))
	if err != nil {
		return state, err
	}
	if len(body) > maxWorkerState || !utf8.Valid(body) {
		return state, errors.New("the worker state is oversized or not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		return state, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return state, errors.New("the worker state has trailing data")
	}
	nonce, err := hex.DecodeString(state.Nonce)
	if err != nil || len(nonce) != 32 || hex.EncodeToString(nonce) != state.Nonce || state.Version != workerVersion || state.StartedAt <= 0 || state.Path == "" || hasControl(state.Path) {
		return state, errors.New("the worker state has an invalid identity or version")
	}
	if state.Loop != nil {
		if err := state.Loop.validate(); err != nil {
			return state, err
		}
	}
	for id, outcome := range state.Result.Outcomes {
		if id == "" || outcome != "success" && outcome != "retry-cap-reached" {
			return state, errors.New("the worker state contains an invalid outcome")
		}
	}
	if state.FinishedAt == nil {
		if state.Settled || state.ExitCode != nil || state.Signal != 0 || state.CoreDumped || state.Failure != "" || len(state.Result.Outcomes) != 0 || len(state.Result.Attempted) != 0 || len(state.Result.Checked) != 0 || state.Result.GeoIPReady != nil {
			return state, errors.New("the unfinished worker state contains a terminal result")
		}
	} else if *state.FinishedAt < state.StartedAt || state.Signal < 0 || state.Signal > 255 ||
		state.ExitCode != nil && (*state.ExitCode < 0 || *state.ExitCode > 255 || state.Signal != 0) ||
		state.CoreDumped && state.Signal == 0 ||
		state.ExitCode == nil && state.Signal == 0 && state.Failure == "" {
		return state, errors.New("the worker state contains an inconsistent terminal disposition")
	}
	return state, nil
}

func writeWorkerState(path string, state workerState) error {
	if old, err := operationFile(path, syscall.O_RDONLY); err == nil {
		old.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".worker-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(state)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func salvageUnfinished(logPath string) error {
	state, err := readWorkerState(logPath + ".status")
	if errors.Is(err, os.ErrNotExist) || err == nil && (state.FinishedAt != nil || state.Settled) {
		return nil
	}
	if err != nil {
		return err
	}
	f, err := operationFile(logPath+".result", syscall.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	res, readErr := readResult(f)
	if len(res.Outcomes) == 0 && len(res.Attempted) == 0 && len(res.Checked) == 0 && res.GeoIPReady == nil {
		return nil
	}
	state.Result = res
	if readErr != nil {
		state.Failure = readErr.Error()
	} else {
		state.Failure = "the worker was interrupted before publishing completion"
	}
	finished := max(time.Now().Unix(), state.StartedAt) // a clock stepped back never ends an Update before it started
	state.FinishedAt = &finished
	return writeWorkerState(logPath+".status", state)
}

// Recover records one finished receipt, once a brief holder of the lifetime lock is gone (briefHold). apply runs while the lock is
// held; a write error leaves the receipt unsettled.
func Recover(logPath string, apply func(int64, map[string]int64, Result, error) error) error {
	return recoverWithin(briefHold, logPath, apply)
}

func recoverWithin(hold time.Duration, logPath string, apply func(int64, map[string]int64, Result, error) error) error {
	lock, err := operationLock(logPath)
	for end := time.Now().Add(hold); errors.Is(err, ErrRunning); lock, err = operationLock(logPath) {
		state, readErr := readWorkerState(logPath + ".status")
		switch {
		case errors.Is(readErr, os.ErrNotExist):
			return nil
		case readErr != nil:
			return readErr
		case state.FinishedAt == nil || state.Settled: // a settled one is the previous Update, before the next publishes its own
			return nil
		case time.Now().After(end):
			return ErrRecoveryRequired
		}
		time.Sleep(time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	state, err := readWorkerState(logPath + ".status")
	if errors.Is(err, os.ErrNotExist) {
		return noWorkerState(logPath)
	}
	if err != nil {
		return err
	}
	if state.Settled {
		return nil
	}
	if state.FinishedAt == nil {
		if err := salvageUnfinished(logPath); err != nil {
			return err
		}
		state, err = readWorkerState(logPath + ".status")
		if err != nil || state.Settled {
			return nil
		}
		if state.FinishedAt == nil { // the worker died before it reported anything: it is recorded as interrupted
			finished := max(time.Now().Unix(), state.StartedAt)
			state.FinishedAt, state.Failure = &finished, "the worker was interrupted before publishing completion"
		}
	}
	res, runErr := state.outcome()
	if err := apply(*state.FinishedAt, state.Occurrences, res, runErr); err != nil {
		return err
	}
	state.Settled = true
	return writeWorkerState(logPath+".status", state)
}

func (s workerState) outcome() (Result, error) {
	if s.FinishedAt == nil {
		return s.Result, errors.New("the worker was interrupted before publishing completion")
	}
	if s.ExitCode != nil && *s.ExitCode == deferredStatus {
		return Result{Checked: s.Result.Checked}, ErrDeferred
	}
	if s.Signal != 0 {
		dump := ""
		if s.CoreDumped {
			dump = " (core dumped)"
		}
		return s.Result, fmt.Errorf("the update program failed: signal: %s%s", syscall.Signal(s.Signal), dump)
	}
	if s.ExitCode != nil && *s.ExitCode != 0 {
		return s.Result, fmt.Errorf("the update program failed: exit status %d", *s.ExitCode)
	}
	if s.Failure != "" {
		return s.Result, errors.New(s.Failure)
	}
	if s.ExitCode == nil {
		return s.Result, errors.New("the worker published no program exit status")
	}
	return s.Result, nil
}

// Admission owns the operation lock until Close or a successful launch transfers it.
type Admission struct {
	lock        *os.File
	logGen      int64
	occurrences map[string]int64
	published   func()
	startedAt   int64 // the gate's admission stamp, which the worker's status carries: an Update has one start (#4260)
}

func (a *Admission) Close() error {
	if a == nil || a.lock == nil {
		return nil
	}
	return a.lock.Close()
}

// Admit takes the lifetime lock for an Update or a Hold, or says why it cannot: ErrRunning while an Update runs, ErrRecoveryRequired
// while a finished one is being recorded. It waits for any other holder, up to briefHold, and then returns ErrRunning.
func (c *Command) Admit(logPath string) (*Admission, error) {
	if c.Loop != nil {
		if err := c.Loop.validate(); err != nil {
			return nil, err
		}
	}
	lock, err := operationLock(logPath)
	for end := time.Now().Add(cmp.Or(c.briefHold, briefHold)); errors.Is(err, ErrRunning); lock, err = operationLock(logPath) {
		state, readErr := readWorkerState(logPath + ".status")
		none := errors.Is(readErr, os.ErrNotExist)
		switch {
		case readErr != nil && !none:
			return nil, fmt.Errorf("cannot observe running worker state: %w", readErr)
		case state.FinishedAt != nil && !state.Settled: // no wait: its recovery may need a lock that the caller holds
			return nil, ErrRecoveryRequired
		case !none && state.FinishedAt == nil, time.Now().After(end):
			return nil, ErrRunning
		}
		time.Sleep(time.Millisecond) // no Update runs, or one was just admitted and publishes its receipt next
	}
	if err != nil {
		return nil, err
	}
	a := &Admission{lock: lock}
	state, err := readWorkerState(logPath + ".status")
	if errors.Is(err, os.ErrNotExist) {
		if err := noWorkerState(logPath); err != nil {
			a.Close()
			return nil, fmt.Errorf("cannot recover worker state: %w", err)
		}
	} else if err != nil {
		a.Close()
		return nil, fmt.Errorf("cannot recover worker state: %w", err)
	} else {
		a.logGen = (state.LogGen + 1) & genMask
	}
	return a, nil
}

func (c *Command) Run(ctx context.Context, req Request, log *os.File) (Result, error) {
	a, err := c.Admit(log.Name())
	if err != nil {
		return Result{}, err
	}
	defer a.Close()
	return a.Launch(ctx, c, req, log)
}

func (a *Admission) Launch(ctx context.Context, c *Command, req Request, log *os.File) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	lock := a.lock
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Result{}, err
	}
	started := a.startedAt
	if started == 0 {
		started = time.Now().Unix()
	}
	state := workerState{
		Version: workerVersion, Nonce: hex.EncodeToString(nonce[:]), Path: c.Path, Request: req, StartedAt: started,
		LogGen: a.logGen, Occurrences: a.occurrences, Loop: c.Loop,
	}
	if err := writeWorkerState(log.Name()+".request", state); err != nil {
		return Result{}, err
	}
	state.Loop = nil // the worker's request alone carries it: the status, which every Core decodes, never does
	request, err := operationFile(log.Name()+".request", syscall.O_RDONLY)
	if err != nil {
		return Result{}, err
	}
	defer request.Close()
	result, err := replaceRegular(log.Name() + ".result")
	if err != nil {
		return Result{}, err
	}
	defer result.Close()
	if err := result.Sync(); err != nil {
		return Result{}, err
	}
	if err := writeWorkerState(log.Name()+".status", state); err != nil {
		return Result{}, err
	}
	if a.published != nil {
		a.published()
	}
	ready, readyW, err := os.Pipe()
	if err != nil {
		return Result{}, err
	}
	defer ready.Close()
	defer readyW.Close()
	release, releaseW, err := os.Pipe()
	if err != nil {
		return Result{}, err
	}
	defer release.Close()
	defer releaseW.Close()
	self, err := os.Executable()
	if err != nil {
		return Result{}, err
	}
	cmd := exec.Command(self, workerArg, log.Name())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, log, log
	cmd.ExtraFiles = []*os.File{request, lock, log, result, readyW, release}
	if c.Loop != nil && c.Loop.toOutput() {
		cmd.ExtraFiles = append(cmd.ExtraFiles, os.Stderr) // the worker's fd 9: its own stderr is the Update log
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var outpost *process.Link
	if c.Loop != nil {
		outpost = c.Loop.link
	}
	defer outpost.WithLink(cmd)() // the settings and the apply are Outpost jobs (#4303)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(log, "the worker could not start: %v\n", err)
		// the receipt says why too, so the recovery that settles this Update does not record an interrupted worker
		finished := max(time.Now().Unix(), state.StartedAt)
		state.FinishedAt, state.Failure = &finished, fmt.Sprintf("the worker could not start: %v", err)
		return Result{}, errors.Join(err, writeWorkerState(log.Name()+".status", state))
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	readyW.Close()
	release.Close()
	if err := ready.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return Result{}, err
	}
	var ack [1]byte
	if _, err := io.ReadFull(ready, ack[:]); err != nil {
		return Result{}, fmt.Errorf("the worker did not acknowledge ownership: %w", err)
	}
	if ack[0] != 1 {
		return Result{}, fmt.Errorf("the worker sent invalid ownership acknowledgement %d", ack[0])
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if _, err := releaseW.Write([]byte{1}); err != nil {
		return Result{}, err
	}
	releaseW.Close()
	lock.Close()
	a.lock = nil
	select {
	case <-ctx.Done():
		return Result{}, ctx.Err()
	case waitErr := <-done:
		terminal, err := readWorkerState(log.Name() + ".status")
		if err != nil {
			return Result{}, fmt.Errorf("the worker completion cannot be read: %w", err)
		}
		if terminal.Nonce != state.Nonce {
			return Result{}, errors.New("the worker completion does not match admission")
		}
		if terminal.FinishedAt == nil {
			partial, parseErr := readResult(result)
			return partial, errors.Join(errors.New("the worker was interrupted before publishing completion"), waitErr, parseErr)
		}
		return terminal.outcome()
	}
}

func runWorker(logPath string) int {
	TuneWorkerMemory()
	request, lock := os.NewFile(3, "request"), os.NewFile(4, "lock")
	log, result := os.NewFile(5, logPath), os.NewFile(6, "result")
	ready, release := os.NewFile(7, "ready"), os.NewFile(8, "release")
	for fd := 3; fd <= 8; fd++ {
		syscall.CloseOnExec(fd)
	}
	defer func() {
		if lock != nil {
			_ = lock.Close()
		}
	}()
	defer request.Close()
	defer log.Close()
	defer result.Close()
	defer ready.Close()
	defer release.Close()
	// the Update cannot finish without the Outpost: its whole group stops with the link, the holder and a job's stand-in too
	process.OnHangup(func() { _ = syscall.Kill(-os.Getpid(), syscall.SIGKILL) })
	state, err := decodeWorkerState(request)
	if err != nil {
		return 1
	}
	if _, err := ready.Write([]byte{1}); err != nil {
		return 1
	}
	ready.Close()
	var commit [1]byte
	if _, err := io.ReadFull(release, commit[:]); err != nil || commit[0] != 1 {
		return 1
	}
	release.Close()
	var remove func()
	if state.Loop != nil {
		var out *os.File
		if state.Loop.toOutput() {
			syscall.CloseOnExec(9)
			out = os.NewFile(9, "output")
		}
		err = runLoop(filepath.Dir(logPath), &state, lock, result, log, out)
		state.Loop = nil
	} else {
		remove, err = runProgram(logPath, &state, lock, result, log)
	}
	if remove != nil {
		defer remove() // runs after the status is published and the lock is closed
	}
	if err != nil {
		state.Failure = err.Error()
	}
	if state.ExitCode != nil && *state.ExitCode == deferredStatus {
		state.Result = Result{Checked: state.Result.Checked}
	}
	finished := max(time.Now().Unix(), state.StartedAt)
	state.FinishedAt = &finished
	if err := writeWorkerState(logPath+".status", state); err != nil {
		fmt.Fprintf(log, "worker completion could not be published: %v\n", err)
		return 1
	}
	_ = lock.Close()
	lock = nil
	return 0
}

// runProgram runs the Update program for the worker of logPath, with the request on stdin and fd 3 the result file. It
// returns the func that removes the stdin file, nil when there is none.
func runProgram(logPath string, state *workerState, lock, result, log *os.File) (func(), error) {
	in, remove, err := scratch(filepath.Dir(logPath), ".stdin-*")
	if err != nil {
		return nil, err
	}
	err = json.NewEncoder(in).Encode(struct {
		Version int `json:"version"`
		Request
	}{protocolVersion, state.Request})
	if err == nil {
		_, err = in.Seek(0, io.SeekStart)
	}
	if err == nil {
		err = runNative(state.Path, lock, result, in, log, state)
		if err != nil {
			state.Failure = err.Error()
		}
		state.Result, err = readResult(result)
		if published, readErr := readWorkerState(logPath + ".status"); readErr == nil {
			state.LogGen = published.LogGen
		}
	}
	return remove, err
}

// holdReport is the native program's wait status, written by the process that keeps the lifetime lock.
type holdReport struct {
	Exit   *int   `json:"exit,omitempty"`
	Signal int    `json:"signal,omitempty"`
	Core   bool   `json:"core,omitempty"`
	Err    string `json:"err,omitempty"`
}

// runNative starts program and waits for it. A separate holder inherits the lifetime lock and
// exits only after program does, so killing this worker does not admit another Update early.
// The program itself must not receive the lock file (TestInheritedDescriptorsDoNotKeepTheLifetimeLock).
func runNative(program string, lock, result, in, log *os.File, state *workerState) error {
	statusR, statusW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer statusR.Close()
	self, err := os.Executable()
	if err != nil {
		statusW.Close()
		return err
	}
	hold := exec.Command(self, holdArg, program)
	hold.ExtraFiles = []*os.File{lock, result, in, log, statusW}
	defer process.WithLink(hold)()
	runErr := hold.Start()
	statusW.Close()
	if runErr != nil {
		return runErr
	}
	runErr = hold.Wait()
	var rep holdReport
	decErr := json.NewDecoder(statusR).Decode(&rep)
	if decErr != nil {
		if runErr != nil {
			return runErr
		}
		return fmt.Errorf("the program holder did not report an exit: %w", decErr)
	}
	switch {
	case rep.Err != "":
		state.Failure = rep.Err
	case rep.Signal != 0:
		state.Signal, state.CoreDumped = rep.Signal, rep.Core
	case rep.Exit != nil:
		exit := *rep.Exit
		state.ExitCode = &exit
	default:
		state.Failure = "the program holder reported no exit status"
	}
	return nil
}

func runHold(program string) int {
	lock, result := os.NewFile(3, "lock"), os.NewFile(4, "result")
	in, log := os.NewFile(5, "stdin"), os.NewFile(6, "log")
	statusW := os.NewFile(7, "status")
	defer lock.Close()
	defer result.Close()
	defer in.Close()
	defer log.Close()
	defer statusW.Close()
	cmd := process.Command(program) // the apply or maintenance job on the Outpost (#4303), or the program itself
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, log, log
	cmd.ExtraFiles = []*os.File{result}
	defer process.WithLink(cmd)()
	err := process.RunIndependent(cmd)
	rep := holdReport{}
	if cmd.ProcessState != nil {
		status := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if status.Signaled() {
			rep.Signal = int(status.Signal())
			rep.Core = status.CoreDump()
		} else {
			exit := status.ExitStatus()
			rep.Exit = &exit
		}
	} else if err != nil {
		rep.Err = err.Error()
	}
	_ = json.NewEncoder(statusW).Encode(rep)
	return 0
}
