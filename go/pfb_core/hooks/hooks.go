// Package hooks runs the ADR-12 update hooks (a port of the former PHP pfb_run_hooks(), docs/specs/go-updater-pipeline.md §5): the vetted
// hook_<when>_*.sh, .py and .star files of the hook directory that the settings/hooks rows name, one after another, under the
// survivor policy. A .star hook runs here on every platform, and never as root (#5107). tests/hooks/fixtures/runner is the parity corpus.
package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/account"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/hookfile"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/starscript"
)

const (
	defaultTimeout = 60 // seconds
	defaultGrace   = 5 * time.Second
	bourneShell    = "/bin/sh"
)

var errTimedOut = errors.New("hook timed out")

// end is how a hook ended as far as the run goes on.
type end int

const (
	ran         end = iota // it exited or was skipped: the next hook runs
	timedOut               // its own timeout ended it: the next hook runs
	cancelled              // the run's context ended before it started
	interrupted            // the run's context ended while it ran
)

// Hook is one stored hook row.
type Hook struct {
	When        string // pre or post
	Script      string // a file name of the hook directory; vetted when the hook runs
	Description string
	Timeout     int64 // seconds; below 1 is the default 60
	Enabled     bool
	Credentials []string // the ids of the credential sets a .star hook gets (issue #5490)
}

// Rows are the hook rows of the settings/hooks projection's value (Store.GetClear("hooks")), in list order.
func Rows(value map[string]any) []Hook {
	list, _ := value["rows"].([]any)
	rows := make([]Hook, 0, len(list))
	for _, item := range list {
		row, _ := item.(map[string]any)
		str := func(key string) string { s, _ := row[key].(string); return s }
		timeout, _ := row["timeout"].(int64)
		enabled, _ := row["enabled"].(bool)
		var sets []string
		for _, set := range objects(row["credentialSets"]) {
			id, _ := set["id"].(string)
			sets = append(sets, id)
		}
		rows = append(rows, Hook{When: str("when"), Script: str("script"), Description: str("description"), Timeout: timeout,
			Enabled: enabled, Credentials: sets})
	}
	return rows
}

// Sets are the credential sets of the credentials projection's value (Store.GetClear("credentials")): each set's values by field.
func Sets(value map[string]any) map[string]map[string]string {
	sets := map[string]map[string]string{}
	for _, set := range objects(value["sets"]) {
		values := map[string]string{}
		for _, v := range objects(set["values"]) {
			name, _ := v["name"].(string)
			values[name], _ = v["value"].(string)
		}
		id, _ := set["id"].(string)
		sets[id] = values
	}
	return sets
}

// objects is a projection's list of objects; nil for anything else.
func objects(v any) []map[string]any {
	items, _ := v.([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// PkgOps are the package operations a Context's PkgOp may name; "" is none.
var PkgOps = []string{"install", "upgrade", "reinstall", "delete"}

// Context is what a fire point tells its hooks, each set on the child only as a PFB_* environment entry.
type Context struct {
	Lifecycle string            // install: PFB_POST_INSTALL=1; uninstall: PFB_PRE_UNINSTALL=1; otherwise both 0
	PkgOp     string            // PFB_PKG_OP: install, upgrade, reinstall, delete or ""
	Vars      map[string]string // the rest (TRIGGER, IP_CHANGED, ...): a name is upper-cased and exported as PFB_<NAME>
}

// Runner runs the hooks of one fire point.
type Runner struct {
	Dir        string        // the hook directory; on the Outpost's link of the .star hooks alone: the hook job has its own
	User       string        // the account a .star hook runs as when the runner is root, which without one runs none
	Log        io.Writer     // the main log: every line and all of each hook's output (nil: none)
	Errors     io.Writer     // the error log: skipped or failed hooks, failed output writes, a cancelled run (nil: none)
	Transcript io.Writer     // the Update transcript: every line and the first 1,048,576 bytes of each hook's output (nil: none)
	Grace      time.Duration // between TERM and KILL; 0 is 5 s
	// SignalLag is how long a hook that ends with a status above 128 waits for the run to be cancelled before it counts
	// as failed rather than cut short: a signal sent to the whole process group can end the hook before its handler has
	// cancelled ctx. 0 waits not at all: only whether ctx has ended when the hook does counts.
	SignalLag time.Duration
	// Hold, when set, is a lock that each .star hook, and on the Outpost's link each other hook's stand-in, keeps until the hook's
	// own process exits, so that a caller killed while a hook runs does not free it early; what a hook starts never gets it (issue #4225).
	Hold *os.File
	// Credentials are the node's credential sets (Sets): a .star hook gets those its row names, on its child's stdin.
	Credentials map[string]map[string]string
}

// Run runs the enabled hooks of when (pre or post) among rows, one after another in list order, and returns when the
// last has exited. A hook's file is vetted on every run, by the Outpost on its link unless it is a .star one, else here
// (hookfile.Vet): one that is not run is logged with the reason. Each hook's own process gets TERM at its timeout and
// KILL after the grace; what it started is left alone, except the process group a .star hook's run() started, which
// dies with it. A hook that is skipped, times out or exits non-zero is logged and the next one runs: the caller never
// fails because of a hook. When ctx ends, a running hook gets TERM and KILL the same way, no further hook starts, and
// one line says the run was cancelled and how many enabled hooks did not run. Output goes to a fresh regular file,
// sanitized into the logs while the hook runs, and read up to its size sampled after the hook exited (output.Capture).
// cut is whether ctx ended the run with an enabled hook unrun or cut short.
func (r Runner) Run(ctx context.Context, when string, rows []Hook, c Context) (cut bool) {
	if when != "pre" && when != "post" {
		return false
	}
	var selected []Hook
	for _, h := range rows {
		if h.Enabled && h.When == when && !blank(h.Script) {
			selected = append(selected, h)
		}
	}
	if len(selected) == 0 {
		return false
	}
	env := environ(when, c)
	for i, h := range selected {
		e := r.run(ctx, when, i, h, env)
		if e != cancelled && e != interrupted {
			continue
		}
		left, plural := len(selected)-i, "s"
		if e == interrupted {
			left--
		}
		if left == 1 {
			plural = ""
		}
		r.sinks().Line(true, "[ pfB Hook ] %s run cancelled; %d enabled hook%s did not run\n", when, left, plural)
		return true
	}
	return false
}

func (r Runner) run(ctx context.Context, when string, index int, h Hook, env []string) end {
	if ctx.Err() != nil {
		return cancelled
	}
	label := strings.Trim(h.Description, " \t\n\r\x00\x0B")
	if label == "" {
		label = fmt.Sprintf("#%d", index)
	}
	skip := func(why string) {
		r.sinks().Line(true, "[ pfB Hook ] %s %s script '%s' %s; skipping\n", when, label, h.Script, why)
	}
	star := strings.HasSuffix(h.Script, ".star")
	job := process.Linked() && !star
	argv := []string{when, h.Script} // the Outpost's hook job judges the file itself (#4452)
	var cred *syscall.Credential
	var secrets []byte
	if !job {
		if r.Dir == "" { // Vet would take the working directory
			skip("cannot run: Core was given no folder of Starlark hooks")
			return ran
		}
		path, why := hookfile.Vet(r.Dir, when, h.Script)
		if star && why == "" {
			if cred, why = r.credential(); cred != nil {
				env = withoutRoots(env)
			}
		}
		if star && why == "" {
			secrets, why = r.secrets(h.Credentials)
		}
		if why != "" {
			skip(why)
			return ran
		}
		argv = []string{path}
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	r.sinks().Line(false, "\n[ pfB Hook ] %s %s (%s, timeout %ds)\n", when, label, h.Script, timeout)
	status, skipped, e := r.exec(ctx, job, argv, env, cred, secrets, time.Duration(min(timeout, math.MaxInt64/int64(time.Second)))*time.Second)
	// decided before any line is written, so that a slow log never widens the window in which a cancel still counts
	cut := status > 128 && (ctx.Err() != nil || r.SignalLag > 0 && cancelledWithin(ctx, r.SignalLag))
	switch {
	case e == timedOut:
		r.sinks().Line(true, "[ pfB Hook ] %s %s TIMED OUT after %ds (killed); continuing\n", when, label, timeout)
	case e != ran:
		return e
	case skipped != "":
		skip(skipped)
	case status != 0:
		r.sinks().Line(true, "[ pfB Hook ] %s %s exited non-zero [ %d ]; continuing\n", when, label, status)
		if cut {
			return interrupted // its status is logged; it still counts as cut short
		}
	default:
		r.sinks().Line(false, "[ pfB Hook ] %s %s completed\n", when, label)
	}
	return ran
}

// cancelledWithin is whether ctx is cancelled now or within lag (Runner.SignalLag). A variable for the tests alone.
var cancelledWithin = func(ctx context.Context, lag time.Duration) bool {
	timer := time.NewTimer(lag)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-timer.C:
		return false
	}
}

// secrets are the values of the credential sets ids names, by set and field, as a .star hook's child reads them on its stdin
// (starscript.Main); nil for none. why names a set the node does not have, or a field of one without a value, never a value.
func (r Runner) secrets(ids []string) (secrets []byte, why string) {
	if len(ids) == 0 {
		return nil, ""
	}
	chosen := map[string]map[string]string{}
	for _, id := range ids {
		set, ok := r.Credentials[id]
		if !ok {
			return nil, "needs the credential set " + id + ", which this node does not have"
		}
		for _, field := range slices.Sorted(maps.Keys(set)) {
			if set[field] == "" {
				return nil, "needs a value for " + field + " of the credential set " + id
			}
		}
		chosen[id] = set
	}
	secrets, _ = json.Marshal(chosen) // strings alone
	return secrets, ""
}

// credential is what a .star hook, and so all it starts, runs with: the runner's own (nil), unless the runner is root; then
// r.User's, or why the hook does not run.
func (r Runner) credential() (cred *syscall.Credential, why string) {
	if os.Geteuid() != 0 {
		return nil, ""
	}
	if r.User == "" {
		return nil, "cannot run as root, and --hook-user names no other user"
	}
	cred, err := account.Credential(r.User)
	if err != nil {
		return nil, "cannot run as root, and not as --hook-user: " + err.Error()
	}
	return cred, ""
}

// hookCommand runs the hook argv names: as the Outpost's hook job (#4303), argv being the fire point and the hook's name; else
// the vetted file at argv's path, a .star one as a pfb-core child (starscript.Main) with cred. A child that drops root gets a
// session of its own, as a hook job does, so that it has no terminal of root's; any other stays in the process group of the
// Update's worker. Either dies with the process that started it, which alone enforces its timeout, and its run() program then
// ends through its own watchdog (process.Run).
func hookCommand(job bool, argv []string, cred *syscall.Credential) *exec.Cmd {
	if job {
		return process.Command(process.JobPrefix+"hook", argv...)
	}
	path := argv[len(argv)-1]
	if !strings.HasSuffix(path, ".star") {
		return exec.Command(argv[0], argv[1:]...)
	}
	self, err := os.Executable()
	cmd := exec.Command(self, starscript.Arg, starscript.HookArg, path)
	cmd.Err = err
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: cred != nil, Credential: cred}
	process.DieWithParent(cmd.SysProcAttr)
	return cmd
}

func (r Runner) grace() time.Duration {
	if r.Grace > 0 {
		return r.Grace
	}
	return defaultGrace
}

// exec runs the hook argv names (hookCommand) under the survivor policy with its output captured (output.Capture): sanitized into the
// logs while the hook runs, and up to its size sampled once the hook's own process has exited and been reaped, so that
// what a service the hook left running writes in between is included. status is the exit status: 128+n for signal n; as
// timeout(1) reports a failure to start, 127 when the program does not exist and 126 when it exists but cannot be
// started; and -1 when no output file can be made. skipped is why the Outpost did not run the hook, else "". secrets, when set,
// are the stdin of a .star hook's child, which reads them whole before the hook runs.
func (r Runner) exec(ctx context.Context, job bool, argv, env []string, cred *syscall.Credential, secrets []byte, timeout time.Duration) (status int, skipped string, e end) {
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, errTimedOut)
	defer cancel()
	var out process.Outcome
	captured := output.Capture("pfb-hook-output-", r.sinks(),
		func(hook *os.File) {
			start := func(argv []string) process.Outcome {
				cmd := hookCommand(job, argv, cred)
				cmd.Env, cmd.Stdout, cmd.Stderr = env, hook, hook
				if secrets != nil { // a pipe the child alone reads: the writer ends once it has, or once the child is gone and this end closed
					in, out, err := os.Pipe()
					if err != nil {
						return process.Outcome{CommandErr: err}
					}
					defer in.Close()
					go func() {
						_, _ = out.Write(secrets)
						_ = out.Close()
					}()
					cmd.Stdin = in
				}
				if !job {
					if r.Hold != nil {
						cmd.ExtraFiles = []*os.File{r.Hold} // a .star hook's child alone gets here with one; it passes it to nothing
					}
					o := process.RunSurvivor(ctx, cmd, r.grace())
					if strings.HasSuffix(argv[0], ".star") && cmd.Process == nil && ctx.Err() == nil { // not started: no process has said why
						fmt.Fprintln(hook, o.CommandErr)
					}
					return o
				}
				report, w, err := os.Pipe()
				if err != nil {
					return process.Outcome{CommandErr: err}
				}
				defer report.Close()
				defer process.WithLink(cmd)()
				cmd.ExtraFiles = append(cmd.ExtraFiles, w) // right after the link, where the stand-in writes why a hook was skipped
				if r.Hold != nil {
					cmd.ExtraFiles = append(cmd.ExtraFiles, r.Hold)
				}
				o := process.RunSurvivor(ctx, cmd, r.grace())
				_ = w.Close()
				why, _ := io.ReadAll(report) // ends at once: only the stand-in, which has exited, held the other end
				skipped = string(why)
				return o
			}
			out = start(argv)
			// a .sh hook with no #! line: sh runs it, as execvp() does; a .py one fails to start
			if strings.HasSuffix(argv[0], ".sh") && errors.Is(out.CommandErr, syscall.ENOEXEC) {
				out = start([]string{bourneShell, argv[0]})
			}
		})
	if !captured {
		return -1, "", ran
	}
	notStarted := ctx.Err() != nil && errors.Is(out.CommandErr, context.Cause(ctx))
	var exit *exec.ExitError
	switch {
	case (out.Interrupted != nil || notStarted) && errors.Is(context.Cause(ctx), errTimedOut):
		return 0, "", timedOut
	case out.Interrupted != nil:
		return 0, "", interrupted
	case notStarted:
		return 0, "", cancelled
	case out.CommandErr == nil:
		return 0, "", ran
	case errors.As(out.CommandErr, &exit):
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), "", ran
		}
		return exit.ExitCode(), skipped, ran
	case errors.Is(out.CommandErr, fs.ErrNotExist):
		return 127, "", ran
	}
	return 126, "", ran
}

func (r Runner) sinks() output.Sinks {
	return output.Sinks{Log: r.Log, Transcript: r.Transcript, Errors: r.Errors}
}

// environ is the hooks' environment: the runner's own without any PFB_* entry, then PFB_<NAME> for each context value
// whose upper-cased name is [A-Z0-9_]+ and that holds no NUL, then PFB_WHEN and the lifecycle entries, which no context
// name replaces. A PkgOp holding a NUL is no operation: PFB_PKG_OP is set empty, as hooks expect it always set.
func environ(when string, c Context) []string {
	vars := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(c.Vars)) {
		upper := strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' {
				return r - 'a' + 'A'
			}
			return r
		}, name)
		value := c.Vars[name]
		if upper != "" && strings.Trim(upper, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == "" && !strings.Contains(value, "\x00") {
			vars[upper] = value
		}
	}
	flag := func(on bool) string {
		if on {
			return "1"
		}
		return "0"
	}
	pkgOp := c.PkgOp
	if strings.Contains(pkgOp, "\x00") {
		pkgOp = ""
	}
	vars["WHEN"], vars["PKG_OP"] = when, pkgOp
	vars["POST_INSTALL"], vars["PRE_UNINSTALL"] = flag(c.Lifecycle == "install"), flag(c.Lifecycle == "uninstall")
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "PFB_") })
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		env = append(env, "PFB_"+name+"="+vars[name])
	}
	return env
}

// withoutRoots is env, root's, for a hook that drops root: what a program needs to run and to reach the network (a proxy,
// an own CA), and the PFB_* entries. Root's shell may have exported a secret, and its HOME is closed to the hook.
func withoutRoots(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(name) {
		case "PATH", "TZ", "LANG", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR":
			return false
		}
		return !strings.HasPrefix(name, "LC_") && !strings.HasPrefix(name, "PFB_")
	})
}

// blank is pfb_is_blank(): nothing but white space, separators, BOMs and NULs.
func blank(s string) bool {
	return strings.TrimFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.In(r, unicode.Z) || r == 0xFEFF || r == 0
	}) == ""
}
