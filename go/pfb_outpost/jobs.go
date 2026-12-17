package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/hookfile"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/turn"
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
	env    []string            // nil: the Outpost's own
	cred   *syscall.Credential // nil: the Outpost's own
	// skipped, when set, is why the hook job does not run its hook (link.Outcome.Skipped); the rest is then unset.
	skipped string
}

// localFeeds is what the localfeed job reads with (#4454): the folders a local feed may sit directly in, and the credential
// Core runs with (nil: the Outpost's own, as Core then runs).
type localFeeds struct {
	dirs []string
	cred *syscall.Credential
}

// readLocalFeedArg makes the Outpost the localfeed job's reader (#4454): `pfb-outpost --read-local-feed URL DIR...`, run
// with Core's credential, so that resolving the path, as reading the file, uses only Core's rights and tells Core nothing
// about a file it could not see itself.
const readLocalFeedArg = "--read-local-feed"

// readLocalFeed is the reader: it writes the bytes of the file the local feed URL args[0] names to stdout, when it is a
// regular file directly in one of the folders args[1:] (#3975), and otherwise says why on stderr and exits 1.
func readLocalFeed(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: pfb-outpost "+readLocalFeedArg+" URL DIR...")
		return 2
	}
	f, err := localFeeds{dirs: args[1:]}.open(args[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer f.Close()
	if _, err := io.Copy(stdout, f); err != nil {
		fmt.Fprintln(stderr, "the local feed could not be read:", err)
		return 1
	}
	return 0
}

// checkLeaf is os.Lstat; a test seam, to swap the leaf between the check and the open.
var checkLeaf = os.Lstat

// open opens the file a local feed's URL names, symlinks resolved, when it is a regular file directly in one of the folders;
// the file opened is the file checked. Every refusal reads alike.
func (f localFeeds) open(raw string) (*os.File, error) {
	refused := fmt.Errorf("%s is not a regular file directly in a folder a local feed may sit in", raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" || u.Host != "" && u.Host != "localhost" {
		return nil, refused
	}
	real, err := filepath.EvalSymlinks(u.Path)
	if err != nil {
		return nil, refused
	}
	checked, err := checkLeaf(real) // before the open, which would wait on a FIFO
	if err != nil || !checked.Mode().IsRegular() || !slices.ContainsFunc(f.dirs, func(d string) bool {
		rd, err := filepath.EvalSymlinks(d)
		return err == nil && filepath.Dir(real) == rd
	}) {
		return nil, refused
	}
	file, err := os.OpenFile(real, os.O_RDONLY|syscall.O_NONBLOCK, 0) // a FIFO swapped in since the check does not wait
	if err != nil {
		return nil, refused
	}
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() || !os.SameFile(info, checked) { // a leaf swapped since the check
		_ = file.Close()
		return nil, refused
	}
	return file, nil
}

// lookup maps a request to its job in the package folder dir, with core Core's program and feeds what the localfeed job
// reads with, or says why it is refused.
func lookup(j link.Job, dir, core string, feeds localFeeds) (spec, error) {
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
	case "localfeed": // #4454: a local feed's bytes, found and read with Core's own rights, so Core learns nothing it could not itself
		if len(j.Args) != 1 || len(j.Env) > 0 {
			return spec{}, errors.New("the localfeed job takes one file:// URL")
		}
		self, err := os.Executable()
		if err != nil {
			return spec{}, err
		}
		// the Outpost looks at no path: the reader, with Core's rights and an empty environment, resolves it
		return spec{argv: append([]string{self, readLocalFeedArg, j.Args[0]}, feeds.dirs...), hangup: killOwn, env: []string{},
			cred: feeds.cred}, nil
	case "hook":
		if len(j.Args) != 2 || j.Args[0] != "pre" && j.Args[0] != "post" {
			return spec{}, errors.New("the hook job takes pre or post and one hook name")
		}
		env := slices.DeleteFunc(os.Environ(), func(e string) bool { return strings.HasPrefix(e, "PFB_") })
		for _, e := range j.Env {
			if !strings.HasPrefix(e, "PFB_") || !strings.Contains(e, "=") {
				return spec{}, fmt.Errorf("the hook job takes PFB_* environment entries only, not %q", e)
			}
		}
		path, why := hookfile.Vet(filepath.Join(dir, "hooks"), j.Args[0], j.Args[1])
		if why != "" {
			return spec{skipped: why}, nil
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

// settingsTurn queues the settings jobs across every link, since none is ever killed: one Core gave up on would otherwise
// overlap the next or finish after it.
var settingsTurn turn.Queue

// ipHoleTurn queues the iphole jobs likewise: a punch Core gave up on, run after the restore that undoes it, would leave the
// address out of its table with nothing to put it back.
var ipHoleTurn turn.Queue

// serveJobs runs each job request on l, from the package folder dir, with core Core's program and feeds what the localfeed job
// reads with, until every holder of Core's end has closed it (a worker of an earlier Core may
// still hold one), then closes l. A platform request is answered from src (nil: refused).
func serveJobs(l *net.UnixConn, dir, core string, feeds localFeeds, lst *listeners, src *platformSource, logf func(string, ...any)) {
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
			after, done := tablesTurn.Next() // taken here, in arrival order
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
			after, done = settingsTurn.Next()
		case "iphole":
			after, done = ipHoleTurn.Next()
		}
		go func() {
			defer ctrl.Close()
			if after != nil {
				<-after
			}
			o := runJob(j, dir, core, feeds, ctrl, files)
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
func runJob(j link.Job, dir, core string, feeds localFeeds, ctrl *net.UnixConn, files []*os.File) link.Outcome {
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	s, err := lookup(j, dir, core, feeds)
	if err == nil && len(files) < 3 {
		err = errors.New("the request has no stdin, stdout and stderr")
	}
	if err != nil {
		return link.Outcome{Exit: 126, Err: "refused: " + err.Error()}
	}
	if s.skipped != "" {
		return link.Outcome{Exit: 126, Skipped: s.skipped}
	}
	start := func(argv []string) (*exec.Cmd, error) {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = s.env
		cmd.Stdin, cmd.Stdout, cmd.Stderr = files[0], files[1], files[2]
		cmd.ExtraFiles = files[3:]
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: s.cred}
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
