package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// pkgDir is the package folder every job's program is compiled against.
const pkgDir = "/usr/local/pkg/pfblockerng"

// hangup is what a job's process gets when Core hangs up its control channel before the job ends: Core's deadline or
// cancel of a settings call, the KILL after a hook's grace, or a Core that stopped while an Update or a lane ran on.
// pfSense's settings code is never signalled: a config.xml write or a service reload killed half done is worse than late.
type hangup int

const (
	leave   hangup = iota // never signalled: settings, apply, maintenance, metrics, counters
	killOwn               // the program's own process only, as timeout --foreground: a hook
)

// spec is one job: its argv, made from data the Outpost checked, and what a hangup does to its process, which runs in a
// session of its own.
type spec struct {
	argv   []string
	hangup hangup
	env    []string // nil: the Outpost's own
}

// lookup maps a request to its job in the package folder dir, with core Core's program, or says why it is refused.
func lookup(j link.Job, dir, core string) (spec, error) {
	program := func(name string) string { return filepath.Join(dir, name) }
	noData := func(s spec) (spec, error) {
		if len(j.Args) > 0 || len(j.Env) > 0 {
			return spec{}, fmt.Errorf("the %s job takes no data", j.Name)
		}
		return s, nil
	}
	switch j.Name {
	case "settings":
		return noData(spec{argv: []string{program("pfb_core_settings.sh")}})
	case "apply":
		return noData(spec{argv: []string{program("pfb_core_update.sh")}})
	case "maintenance":
		return noData(spec{argv: []string{program("pfb_core_maintenance.sh")}})
	case "metrics":
		return noData(spec{argv: []string{program("pfb_core_metrics.sh")}})
	case "counters":
		if len(j.Args) == 0 || len(j.Env) > 0 || slices.ContainsFunc(j.Args, func(v string) bool { return v != "clearip" && v != "cleardnsbl" }) {
			return spec{}, errors.New("the counters job takes clearip and cleardnsbl only")
		}
		return spec{argv: append([]string{program("pfb_core_counters.sh")}, j.Args...)}, nil
	case "iphole": // issue #1508: punch or restore one address in one pfBlockerNG table, as Core directs
		if len(j.Args) != 3 || len(j.Env) > 0 || j.Args[0] != "punch" && j.Args[0] != "restore" || !ipHoleTarget(j.Args[1], j.Args[2]) {
			return spec{}, errors.New("the iphole job takes punch or restore, a pfBlockerNG table and an address of its family")
		}
		return spec{argv: append([]string{program("pfb_core_iphole.sh")}, j.Args...)}, nil
	case "hook":
		if len(j.Args) != 1 {
			return spec{}, errors.New("the hook job takes one hook name")
		}
		path, err := hookPath(j.Args[0], dir)
		if err != nil {
			return spec{}, err
		}
		env := slices.DeleteFunc(os.Environ(), func(e string) bool { return strings.HasPrefix(e, "PFB_") })
		for _, e := range j.Env {
			if !strings.HasPrefix(e, "PFB_") || !strings.Contains(e, "=") {
				return spec{}, fmt.Errorf("the hook job takes PFB_* environment entries only, not %q", e)
			}
		}
		argv := []string{path}
		if strings.HasSuffix(path, ".star") { // Core's Starlark child on the vetted path: starscript.Arg, starscript.HookArg
			argv = []string{core, "--star-script", "--hook", path}
		}
		return spec{argv: argv, hangup: killOwn, env: append(env, j.Env...)}, nil
	}
	return spec{}, fmt.Errorf("no job is named %q", j.Name)
}

// ipHoleTarget reports whether table is a pfBlockerNG table name (pfB_, then letters, digits and underscores, then _v4 or
// _v6; 31 characters at most, pf's limit) and address a plain address of its family.
func ipHoleTarget(table, address string) bool {
	name, ok := strings.CutPrefix(table, "pfB_")
	a, err := netip.ParseAddr(address)
	if !ok || len(table) > 31 || err != nil || a.Zone() != "" || a.Is4In6() || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
		return false
	}
	return a.Is4() && strings.HasSuffix(name, "_v4") || a.Is6() && strings.HasSuffix(name, "_v6")
}

// hookPath is the hook named name, as Core's runner vets it (pfb_hook_script_valid()): a bare hook_pre_ or hook_post_ name
// ending .sh, .py or .star of a regular file directly in the hook folder; a symlink to a file there counts, one leading out does not.
func hookPath(name, pkg string) (string, error) {
	if strings.Contains(name, "/") || !strings.HasPrefix(name, "hook_pre_") && !strings.HasPrefix(name, "hook_post_") ||
		!strings.HasSuffix(name, ".sh") && !strings.HasSuffix(name, ".py") && !strings.HasSuffix(name, ".star") {
		return "", fmt.Errorf("%q is no hook name", name)
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(pkg, "hooks"))
	if err != nil {
		return "", err
	}
	path := filepath.Join(pkg, "hooks", name)
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(real); err != nil || filepath.Dir(real) != dir || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is no regular file in the hook folder", name)
	}
	return path, nil
}

// turn queues work to run one at a time, in arrival order: last is the last one's, closed once it ends.
type turn struct {
	mu   sync.Mutex
	last chan struct{}
}

// next queues one: it returns the turn to wait for (nil: none) and the one to close when it ends.
func (q *turn) next() (after, done chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	after, q.last = q.last, make(chan struct{})
	return after, q.last
}

// settingsTurn queues the settings jobs across every link, since none is ever killed: one Core gave up on would otherwise
// overlap the next or finish after it.
var settingsTurn turn

// ipHoleTurn queues the iphole jobs likewise: a punch Core gave up on, run after the restore that undoes it, would leave the
// address out of its table with nothing to put it back.
var ipHoleTurn turn

// serveJobs runs each job request on l, from the package folder dir and with core Core's program, until every holder of Core's end has closed it (a worker of an earlier Core may
// still hold one), then closes l. A platform request is answered from src (nil: refused).
func serveJobs(l *net.UnixConn, dir, core string, lst *listeners, src *platformSource, logf func(string, ...any)) {
	defer l.Close()
	for {
		j, ctrl, files, err := link.ReadJob(l)
		if err != nil {
			return
		}
		if j.Name == link.Listeners || j.Name == link.ListenersUp || j.Name == link.ListenersDown {
			go answerListeners(j, ctrl, files, lst, logf)
			continue
		}
		if j.Name == link.Platform {
			go answerPlatform(j, ctrl, files, src, logf)
			continue
		}
		if j.Name == link.Tables {
			after, done := tablesTurn.next() // taken here, in arrival order
			go func() {
				defer close(done)
				if after != nil {
					<-after
				}
				answerTables(j, ctrl, files, pf, logf)
			}()
			continue
		}
		var after, done chan struct{}
		switch j.Name { // taken here, in arrival order
		case "settings":
			after, done = settingsTurn.next()
		case "iphole":
			after, done = ipHoleTurn.next()
		}
		go func() {
			defer ctrl.Close()
			if after != nil {
				<-after
			}
			o := runJob(j, dir, core, ctrl, files)
			if done != nil {
				close(done)
			}
			if o.Err != "" {
				logf("the %s job: %s", j.Name, o.Err)
			}
			_ = json.NewEncoder(ctrl).Encode(o)
		}()
	}
}

// answerListeners answers a listener request (data-free: anything else is refused) with every socket the Outpost holds.
func answerListeners(j link.Job, ctrl *net.UnixConn, files []*os.File, lst *listeners, logf func(string, ...any)) {
	defer ctrl.Close()
	closeAll(files)
	if len(j.Args)+len(j.Env)+len(files) > 0 {
		_ = link.WriteBound(ctrl, link.Bound{Err: "refused: the " + j.Name + " request takes no data"}, nil)
		return
	}
	b, held, gen := lst.ask(j.Name)
	err := link.WriteBound(ctrl, b, held)
	closeAll(held)
	if err != nil {
		logf("cannot answer %s: %v", j.Name, err)
		if j.Name == link.ListenersUp {
			lst.undoUp(gen)
		}
	}
}

func closeAll(files []*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

// runJob runs j with files as its fds 0, 1, 2, 3... and waits for its own process. TERM read on ctrl goes to that
// process; a hangup on ctrl is answered by the job's policy.
func runJob(j link.Job, dir, core string, ctrl *net.UnixConn, files []*os.File) link.Outcome {
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	s, err := lookup(j, dir, core)
	if err == nil && len(files) < 3 {
		err = errors.New("the request has no stdin, stdout and stderr")
	}
	if err != nil {
		return link.Outcome{Exit: 126, Err: "refused: " + err.Error()}
	}
	start := func(argv []string) (*exec.Cmd, error) {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = s.env
		cmd.Stdin, cmd.Stdout, cmd.Stderr = files[0], files[1], files[2]
		cmd.ExtraFiles = files[3:]
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		return cmd, cmd.Start()
	}
	cmd, err := start(s.argv)
	// a .sh hook with no #! line: sh runs it, as execvp() does; a .py one fails to start
	if s.hangup == killOwn && strings.HasSuffix(s.argv[0], ".sh") && errors.Is(err, syscall.ENOEXEC) {
		cmd, err = start([]string{"/bin/sh", s.argv[0]})
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return link.Outcome{Exit: 127, Err: err.Error()}
	case err != nil:
		return link.Outcome{Exit: 126, Err: err.Error()}
	}
	for _, f := range files {
		_ = f.Close() // the job holds its own copies
	}
	files = nil
	exited := make(chan struct{})
	go func() {
		var b [1]byte
		for {
			if _, err := ctrl.Read(b[:]); err != nil {
				select {
				case <-exited:
				default:
					if s.hangup == killOwn {
						_ = cmd.Process.Kill()
					}
				}
				return
			}
			if b[0] == link.Term && j.Name != "settings" { // the settings job is never signalled, not even on Core's word
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
		}
	}()
	_ = cmd.Wait()
	close(exited)
	ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if ws.Signaled() {
		return link.Outcome{Signal: int(ws.Signal())}
	}
	return link.Outcome{Exit: ws.ExitStatus()}
}
