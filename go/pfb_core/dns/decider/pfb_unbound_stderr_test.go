package decider

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The module's sys.stderr is a logger that appends "<asctime>|ERROR| <message stripped>" rows to py_error.log in the log
// directory, and does not repeat a message equal to the one before it (init_standard, pfb_unbound.py log_stderr). The Log
// Browser reads that file. The shim's log_err, log_warn and log_info are another channel: they print to sys.__stderr__.

// rowTime is the asctime of a row: "YYYY-MM-DD HH:MM:SS,mmm" in local time.
const rowTime = `\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}`

// bootWithLogDir boots a module from an ini that holds ini, its logs in a directory of its own.
func bootWithLogDir(t *testing.T, ini string) (module *pfbUnbound, logDir string) {
	t.Helper()
	logDir = t.TempDir()
	module, err := initStandard(MODULE_ID, modIniDir(t, ini), logDir)
	if err != nil || module == nil {
		t.Fatalf("initStandard = (%v, %v), want a module", module, err)
	}
	stopModule(t, module)
	return module, logDir
}

func readPyError(t *testing.T, logDir string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(logDir, "py_error.log"))
	if err != nil {
		t.Fatalf("py_error.log: %v", err)
	}
	return string(text)
}

// A module error is one py_error.log row of exactly the shape Python writes, and not a line on the process stderr.
func TestAModuleErrorIsOnePyErrorLogRowInPythonsFormat(t *testing.T) {
	out := captureLog(t)
	_, logDir := bootWithLogDir(t, "[MAIN]\npython_enable = true\n[GP_Bypass_List]\n0 = not-an-ip\n")

	want := regexp.MustCompile(`^` + rowTime + `\|ERROR\| \[pfBlockerNG\]: Failed to parse: GP_Bypass_List: row:0 line:not-an-ip\n$`)
	if got := readPyError(t, logDir); !want.MatchString(got) {
		t.Fatalf("py_error.log is %q, want one row matching %s", got, want)
	}
	if strings.Contains(out.String(), "GP_Bypass_List") {
		t.Fatalf("the module error also went to the process stderr: %q (Python's redirect sent it to py_error.log only)", out)
	}
}

// A message equal to the one before it is written once; a different one, then the first again, is written again.
func TestARepeatedModuleErrorIsWrittenOnce(t *testing.T) {
	_ = captureLog(t)
	_, logDir := bootWithLogDir(t, "[MAIN]\npython_enable = true\n")
	for _, name := range []string{"one", "one", "one", "two", "one"} {
		pyStderr("[pfBlockerNG]: Failed to parse: " + name + "\n")
	}

	var want bytes.Buffer
	for _, name := range []string{"one", "two", "one"} {
		want.WriteString("ROW Failed to parse: " + name + "\n")
	}
	got := regexp.MustCompile(`(?m)^`+rowTime+`\|ERROR\| \[pfBlockerNG\]: `).ReplaceAllString(readPyError(t, logDir), "ROW ")
	if got != want.String() {
		t.Fatalf("py_error.log rows:\n%s\nwant:\n%s", got, want.String())
	}
}

// redirected is a module of its own whose sys.stderr is py_error.log in a directory of its own.
func redirected(t *testing.T) (logDir string) {
	t.Helper()
	logDir = t.TempDir()
	m := &pfbUnbound{logDir: logDir}
	m.redirectStderr()
	t.Cleanup(m.restoreStderr)
	return logDir
}

// The writes of testdata/gen_pfb_unbound_stderr_oracle.py leave in py_error.log what the shipped log_stderr left there:
// a repeat is not written, a message that differs only by its newline is, trailing whitespace is stripped, several lines
// stay several lines.
func TestPyErrorLogHoldsWhatTheShippedLoggerWrote(t *testing.T) {
	raw, err := os.ReadFile("testdata/pfb_unbound_stderr_oracle.json")
	if err != nil {
		t.Fatal(err)
	}
	var oracle struct {
		Writes []string `json:"writes"`
		File   string   `json:"file"`
	}
	if err := json.Unmarshal(raw, &oracle); err != nil {
		t.Fatal(err)
	}
	logDir := redirected(t)
	for _, msg := range oracle.Writes {
		pyStderr(msg)
	}
	got := regexp.MustCompile(`(?m)^`+rowTime+`\|`).ReplaceAllString(readPyError(t, logDir), "<ASCTIME>|")
	if got != oracle.File {
		t.Fatalf("py_error.log is\n%q\nthe shipped logger wrote\n%q", got, oracle.File)
	}
}

// asctime is "%Y-%m-%d %H:%M:%S,mmm", the milliseconds cut, not rounded.
func TestPyErrorLogRowCarriesPythonsAsctime(t *testing.T) {
	logDir := redirected(t)
	previous := stderrNow
	stderrNow = func() time.Time { return time.Date(2026, 11, 10, 17, 8, 47, 987_999_999, time.Local) }
	t.Cleanup(func() { stderrNow = previous })
	pyStderr("[pfBlockerNG]: x")
	if got, want := readPyError(t, logDir), "2026-11-10 17:08:47,987|ERROR| [pfBlockerNG]: x\n"; got != want {
		t.Fatalf("py_error.log is %q, want %q", got, want)
	}
}

// The shim's log_err, log_warn and log_info are sys.__stderr__ in Python: they stay on the process stderr and never reach
// py_error.log.
func TestShimLogLinesStayOnTheProcessStderr(t *testing.T) {
	out := captureLog(t)
	logDir := redirected(t)
	logErr("shim error")
	logWarn("shim warning")
	logInfo("shim info")
	if got := readPyError(t, logDir); got != "" {
		t.Fatalf("py_error.log holds %q, want nothing: those lines are not sys.stderr", got)
	}
	if want := "pfb_dns_proxy error: shim error\npfb_dns_proxy warning: shim warning\npfb_dns_proxy info: shim info\n"; out.String() != want {
		t.Fatalf("process stderr is %q, want %q", out, want)
	}
}

// A py_error.log that cannot be written does not lose the error: it goes to the process stderr, and the failure is said once.
func TestAnUnwritablePyErrorLogFallsBackToTheProcessStderrWithOneLine(t *testing.T) {
	logDir := redirected(t)
	out := captureLog(t)
	path := filepath.Join(logDir, "py_error.log")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil { // a directory where the file was: opening it for append fails (EISDIR) for every user, root included
		t.Fatal(err)
	}
	pyStderr("[pfBlockerNG]: one")
	pyStderr("[pfBlockerNG]: two")
	text := out.String()
	if n := strings.Count(text, "cannot write"); n != 1 {
		t.Fatalf("the failure was said %d times, want once:\n%s", n, text)
	}
	for _, msg := range []string{"[pfBlockerNG]: one", "[pfBlockerNG]: two"} {
		if !strings.Contains(text, "pfb_dns_proxy error: "+msg+"\n") {
			t.Fatalf("the process stderr lacks %q:\n%s", msg, text)
		}
	}
}

// replaceWithDir puts a directory where py_error.log was: appending to it fails (EISDIR) for every user, root included.
func replaceWithDir(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

// A py_error.log that cannot be opened when the module boots is removed once (unbound did not create it, so it may not own
// it) and created again, and the module's errors go to the new file.
func TestARegularPyErrorLogThatCannotBeOpenedIsRemovedAndCreatedAgain(t *testing.T) {
	_ = captureLog(t)
	dir := t.TempDir()
	path := filepath.Join(dir, pyErrorLogName)
	if err := os.WriteFile(path, []byte("a row of the previous owner\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opens := 0
	previous := stderrTouch
	stderrTouch = func(p string) error {
		if opens++; opens == 1 {
			return errors.New("permission denied")
		}
		return touch(p)
	}
	t.Cleanup(func() { stderrTouch = previous })
	m := &pfbUnbound{logDir: dir}
	m.redirectStderr()
	t.Cleanup(m.restoreStderr)

	if opens != 2 {
		t.Fatalf("py_error.log was opened %d times, want 2: the failed open, then the open of the file created again", opens)
	}
	if got := readPyError(t, dir); got != "" {
		t.Fatalf("py_error.log holds %q, want the previous owner's file gone and an empty one", got)
	}
	pyStderr("[pfBlockerNG]: after")
	if got := readPyError(t, dir); !strings.HasSuffix(got, "|ERROR| [pfBlockerNG]: after\n") {
		t.Fatalf("py_error.log holds %q, want the module's error in the new file", got)
	}
}

// What is not a regular file is not removed: a py_error.log that stays unopenable is said once on the process stderr and
// the module's errors stay there.
func TestAPyErrorLogThatCannotBeOpenedStaysAndErrorsStayOnTheProcessStderr(t *testing.T) {
	out := captureLog(t)
	dir := t.TempDir()
	path := filepath.Join(dir, pyErrorLogName)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	m := &pfbUnbound{logDir: dir}
	m.redirectStderr()
	t.Cleanup(m.restoreStderr)

	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatalf("%s = (%v, %v), want the directory left where it is", path, info, err)
	}
	if n := strings.Count(out.String(), "cannot open"); n != 1 {
		t.Fatalf("the failed open was said %d times, want once:\n%s", n, out)
	}
	pyStderr("[pfBlockerNG]: one")
	if !strings.Contains(out.String(), "pfb_dns_proxy error: [pfBlockerNG]: one\n") {
		t.Fatalf("the process stderr lacks the module's error:\n%s", out)
	}
}

// A module boots with the message before forgotten: the same message is a row of its file.
func TestRedirectForgetsTheMessageBefore(t *testing.T) {
	_ = captureLog(t)
	_ = redirected(t)
	pyStderr("[pfBlockerNG]: same")

	second := redirected(t)
	pyStderr("[pfBlockerNG]: same")
	if got := readPyError(t, second); !strings.HasSuffix(got, "|ERROR| [pfBlockerNG]: same\n") {
		t.Fatalf("the second module's py_error.log holds %q, want the message the first module wrote last, again", got)
	}
}

// A module boots with the "cannot write" state forgotten: a file it cannot write is said again, once.
func TestRedirectForgetsTheFailureAlreadySaid(t *testing.T) {
	out := captureLog(t)
	first := redirected(t)
	replaceWithDir(t, filepath.Join(first, pyErrorLogName))
	pyStderr("[pfBlockerNG]: first") // says "cannot write" for the first module

	second := redirected(t)
	replaceWithDir(t, filepath.Join(second, pyErrorLogName))
	pyStderr("[pfBlockerNG]: second")
	if n := strings.Count(out.String(), "cannot write"); n != 2 {
		t.Fatalf("the unwritable file was said %d times across two modules, want once each:\n%s", n, out)
	}
}

// Only the module that redirected sys.stderr gives it back: a module that was replaced does not undo its successor's.
func TestARetiredModuleDoesNotRestoreTheStderrOfItsSuccessor(t *testing.T) {
	_ = captureLog(t)
	firstDir, secondDir := t.TempDir(), t.TempDir()
	first, second := &pfbUnbound{logDir: firstDir}, &pfbUnbound{logDir: secondDir}
	first.redirectStderr()
	second.redirectStderr()
	t.Cleanup(second.restoreStderr)
	first.restoreStderr()
	pyStderr("[pfBlockerNG]: to the second")
	if got := readPyError(t, secondDir); !strings.HasSuffix(got, "|ERROR| [pfBlockerNG]: to the second\n") {
		t.Fatalf("the second module's py_error.log holds %q, want its error: the first module restored it", got)
	}
}

// deinit gives sys.stderr back to the process: what the module writes afterwards is not a py_error.log row.
func TestDeinitGivesStderrBackToTheProcess(t *testing.T) {
	out := captureLog(t)
	logDir := t.TempDir()
	m, err := initStandard(MODULE_ID, modIniDir(t, "[MAIN]\npython_enable = true\n"), logDir)
	if err != nil {
		t.Fatal(err)
	}
	m.deinit()
	pyStderr("[pfBlockerNG]: after deinit")
	if got := readPyError(t, logDir); got != "" {
		t.Fatalf("py_error.log holds %q after deinit, want nothing", got)
	}
	if !strings.Contains(out.String(), "pfb_dns_proxy error: [pfBlockerNG]: after deinit\n") {
		t.Fatalf("the process stderr lacks the error written after deinit:\n%s", out)
	}
}

// takePyError is what the modules of these tests (they all log to testLogDir) wrote to py_error.log since the last take,
// each row without its asctime and level. It empties the file and leaves the message before as it is: a module that
// writes the same message again writes no second row, as in Python.
func takePyError() string {
	path := filepath.Join(testLogDir, pyErrorLogName)
	raw, _ := os.ReadFile(path)
	_ = os.Truncate(path, 0)
	return regexp.MustCompile(`(?m)^`+rowTime+`\|ERROR\| `).ReplaceAllString(string(raw), "")
}

// drainPyError is takePyError, and forgets the message before as a freshly booted module has it, so that the same message
// written again is written again.
func drainPyError() string {
	rows := takePyError()
	stderrRedirect.mu.Lock()
	stderrRedirect.last = ""
	stderrRedirect.mu.Unlock()
	return rows
}

// Without a log folder (#5010) the module's errors are lines of Core's output, each marked as an error and repeated as little as in
// py_error.log, and no file is made, in the working directory either. An error is one line, whatever a name in it holds.
func TestWithoutALogFolderTheErrorsAreLinesOfCoresOutput(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	out := captureLog(t)
	f, err := Open(Options{StatsDir: t.TempDir(), RowsOnly: true, Rows: func(string, []string) {}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { noLogDir.Store(false) })
	defer f.Close()
	out.Reset()
	for _, msg := range []string{"[pfBlockerNG]: one\n", "[pfBlockerNG]: one\n", "bad name a\n<0>pfb_dns_proxy info: b\x1b\n", "[pfBlockerNG]: one\n"} {
		pyStderr(msg)
	}
	logInfo("a\nb")
	logWarn("slow")
	want := "<3>pfb_dns_proxy error: [pfBlockerNG]: one\n" + `<3>pfb_dns_proxy error: bad name a\x0A<0>pfb_dns_proxy info: b\x1B` + "\n" +
		"<3>pfb_dns_proxy error: [pfBlockerNG]: one\n" + `pfb_dns_proxy info: a\x0Ab` + "\npfb_dns_proxy warning: slow\n"
	if out.String() != want {
		t.Errorf("output:\n%s\nwant:\n%s", out, want)
	}
	if files, err := os.ReadDir(cwd); err != nil || len(files) != 0 {
		t.Errorf("the working directory holds %v (%v), want nothing", files, err)
	}
}

// With a log folder, after a decider without one too, the output's lines are as they were: no mark, the text as it is.
func TestWithALogFolderTheOutputIsAsBefore(t *testing.T) {
	out := captureLog(t)
	noLogDir.Store(true)
	logDir := t.TempDir()
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: logDir})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out.Reset()
	logErr("a\nb")
	pyStderr("[pfBlockerNG]: one\n")
	if want := "pfb_dns_proxy error: a\nb\n"; out.String() != want {
		t.Errorf("output %q, want %q", out, want)
	}
	if got := readPyError(t, logDir); !strings.HasSuffix(got, "|ERROR| [pfBlockerNG]: one\n") {
		t.Errorf("py_error.log is %q", got)
	}
}

// stuckOutput is an output whose writes say they began and then wait.
type stuckOutput struct{ began, release chan struct{} }

func (o stuckOutput) Write(p []byte) (int, error) {
	o.began <- struct{}{}
	<-o.release
	return len(p), nil
}

// Without a log folder an output that takes nothing holds only who writes to it: a repeat of the error returns at once.
func TestARepeatedErrorDoesNotWaitForAStuckOutput(t *testing.T) {
	captureLog(t) // gives logOutput back
	m := &pfbUnbound{}
	m.redirectStderr()
	t.Cleanup(m.restoreStderr)
	out := stuckOutput{make(chan struct{}, 2), make(chan struct{})}
	logOutput = out
	first, repeat := make(chan struct{}), make(chan struct{})
	go func() { defer close(first); pyStderr("one\n") }()
	<-out.began
	go func() { defer close(repeat); pyStderr("one\n") }()
	select {
	case <-repeat:
	case <-time.After(30 * time.Second):
		t.Error("a repeat waits for the first error's write")
	}
	close(out.release)
	<-first
	<-repeat
	if len(out.began) != 0 {
		t.Error("the repeat was written")
	}
}
