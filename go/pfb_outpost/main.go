// Command pfb-outpost is pfBlockerNG's root process on pfSense (#4303). It owns the API socket that PHP calls and runs Core
// as its child; Core keeps no listening socket. The Outpost reads the caller's kernel credential and answers SimulateFirewall
// itself: it reads pf's loaded rules and says what pf would do with a new connection (#5138). Every other request is
// reverse-proxied to Core: the Outpost makes a socketpair per request and hands one end to Core over the link
// (go/internal/link) with the caller's uid, so Core's own admission stays as it was.
//
//	pfb-outpost --socket PATH --core PATH --core-pidfile PATH [--tls-pem PATH] [--crash-file PATH] [--unbound-conf PATH]
//	            [--filter-log PATH] [--core-user NAME --core-state DIR [--core-folder DIR]...] [--feed-local-dir DIR]... -- CORE-ARGS...
//	pfb-outpost --read-local-feed URL DIR...   (the localfeed job's reader, which the Outpost runs with Core's credential)
//
// --socket       the API's Unix socket: its folder is made 0700 and the socket 0600
// --core         Core's program, run as `CORE --link-fd 3 --jobs-fd 4 [--dns-only] CORE-ARGS...` with the API link as fd 3 and the job link as fd 4
// --core-pidfile receives Core's pid while it runs (pfB-DNS's ready check compares its own marker with it)
// --tls-pem      pfB-DNS's certificate file (the chain, then the key), root's alone: read for, and handed with, each listener
// answer while a DoT, DoH or DoQ socket is wanted
// --crash-file   keeps the count of Core's exits across the Outpost's own restarts; without it the count is in memory only
// --filter-log   pf's filter log, whose lines of pfBlockerNG's rules are sent to Core as firewall events (filterlog.go, #4723); without
// it none are
// --core-user    the account Core runs as, with its own group alone (#4229); without it Core runs as the Outpost does. Before
// each start Core's folders, --core-state (0700) and each --core-folder (0755), are made and handed to it (coreuser.go); a
// start that cannot be prepared, the account missing or root's, starts no Core and counts as an exit
// --feed-local-dir a folder a local (file://) feed may sit directly in (#4454): the localfeed job serves Core such a feed's
// bytes, read with Core's own credential; Core holds no such folder
//
// Core that exits is started again at once, or 5 s later when it exited before within 10 minutes, until it has exited 5 times within
// them: then safe mode (#4451) runs it for pfB-DNS alone (--dns-only, #4986), until the driver's reset removes the crash file and restarts the
// Outpost. In safe mode only the jobs pfB-DNS needs run, and a pfSense notice names Core's last exit. Core dies with the Outpost: it reads EOF on the link
// and stops, or, while it still starts, gets TERM from the kernel (parent-death signal). TERM or INT: the Outpost stops
// taking connections, sends Core TERM, waits up to 4 s (below the rc script's KILL at 5 s), KILLs it, removes the socket
// and the pidfile and exits 0. Exit 2 is a usage error, 1 a socket it cannot listen on.
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/peercred"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfread"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/unixsock"
)

var (
	restartDelay = 5 * time.Second // a test shortens it
	stopGrace    = 4 * time.Second
	ownSignals   bool           // main sets it: run then owns TERM and INT
	peerUID      = peercred.UID // a test reads callers of many uids without root
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == readLocalFeedArg {
		os.Exit(readLocalFeed(os.Args[2:], os.Stdout, os.Stderr))
	}
	ownSignals = true
	os.Exit(run(context.Background(), os.Args[1:], os.Stderr))
}

const usage = "pfb-outpost: usage: pfb-outpost --socket PATH --core PATH --core-pidfile PATH [--tls-pem PATH] [--crash-file PATH] [--unbound-conf PATH] " +
	"[--filter-log PATH] [--core-user NAME --core-state DIR [--core-folder DIR]...] [--feed-local-dir DIR]... -- CORE-ARGS..."

func run(ctx context.Context, args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("pfb-outpost", flag.ContinueOnError)
	fl.SetOutput(stderr)
	socket := fl.String("socket", "", "the API's Unix socket")
	core := fl.String("core", "", "Core's program")
	pidfile := fl.String("core-pidfile", "", "receives Core's pid while it runs")
	pem := fl.String("tls-pem", "", "pfB-DNS's certificate file")
	crashFile := fl.String("crash-file", "", "keeps the count of Core's exits")
	unboundConf := fl.String("unbound-conf", "", "the Resolver's config, whose access-control rows the platform document carries")
	filterLog := fl.String("filter-log", "", "the firewall's log, whose pfBlockerNG lines are sent to Core")
	coreUserName := fl.String("core-user", "", "the account Core runs as")
	coreState := fl.String("core-state", "", "Core's state folder, handed to --core-user")
	var coreFolders []string
	fl.Func("core-folder", "a folder of Core's, handed to --core-user (repeatable)", func(v string) error {
		coreFolders = append(coreFolders, v)
		return nil
	})
	var feedDirs []string
	fl.Func("feed-local-dir", "a folder a local feed may sit directly in (repeatable)", func(v string) error {
		if !filepath.IsAbs(v) {
			return errors.New("not an absolute path")
		}
		feedDirs = append(feedDirs, v)
		return nil
	})
	// Core's flags follow a "--": the Outpost never reads them as its own
	if err := fl.Parse(args); err != nil || *socket == "" || *core == "" || *pidfile == "" || (*coreUserName == "") != (*coreState == "") ||
		*coreUserName == "" && len(coreFolders) > 0 ||
		len(args) == len(fl.Args()) || args[len(args)-len(fl.Args())-1] != "--" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	coreArgs := fl.Args()
	if ownSignals {
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
		defer stop()
	}
	logger := log.New(stderr, "pfb_outpost: ", log.LstdFlags)
	ln, err := unixsock.Listen(*socket, -1)
	if err != nil {
		logger.Printf("cannot listen on %s: %v", *socket, err)
		return 1
	}
	s := &supervisor{core: *core, args: coreArgs, feedDirs: feedDirs, pidfile: *pidfile, crashFile: *crashFile, logf: logger.Printf, listeners: newListeners(pkgDir, filepath.Dir(*socket), *pem, logger.Printf)}
	if *coreUserName != "" {
		s.user = &coreUser{name: *coreUserName, state: *coreState, folders: coreFolders}
	}
	s.listeners.follow(*unboundConf)
	go s.listeners.watch(ctx.Done())
	s.platform = newPlatformSource(func() ([]byte, error) { return s.listeners.settings([]byte(`{"version":1,"op":"dns"}`)) },
		s.platformChanged, s.logf)
	s.platform.unboundConf = *unboundConf
	go s.platform.run(ctx)
	if *filterLog != "" {
		s.firewall = newFilterReader(*filterLog, func(ctx context.Context, body []byte) (int, error) {
			return s.callCore(ctx, "FirewallEvents", body)
		}, s.logf)
		go s.firewall.run(ctx)
	}
	srv := &http.Server{
		Handler:           s.proxy(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uid, err := peerUID(c.(*net.UnixConn))
			return context.WithValue(ctx, callerKey{}, caller{uid: uid, err: err})
		},
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	supCtx, stopCore := context.WithCancel(ctx)
	defer stopCore()
	supervised := make(chan struct{})
	go func() { s.run(supCtx); close(supervised) }()
	logger.Printf("serving the API on %s; Core is %s", *socket, *core)
	code := 0
	select {
	case err := <-served:
		logger.Printf("stopped serving: %v", err)
		code = 1
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), stopGrace)
	defer cancel()
	go func() { _ = srv.Shutdown(shut) }() // no new connections; requests in flight end with Core
	stopCore()
	<-supervised
	s.listeners.stop() // Core is gone: Unbound gets port 53 back once pfB-DNS is off
	_ = srv.Close()    // closing the listener removes the socket
	logger.Printf("stopped")
	return code
}

type callerKey struct{}

type caller struct {
	uid uint32
	err error
}

// supervisor runs Core and holds the Outpost's end of its current link.
type supervisor struct {
	core      string
	args      []string
	pidfile   string
	crashFile string // the crash count's file; "": in memory only
	logf      func(string, ...any)
	listeners *listeners
	platform  *platformSource                                                            // nil: none, as in a test
	user      *coreUser                                                                  // nil: Core runs as the Outpost
	firewall  *filterReader                                                              // nil: no filter log is read
	feedDirs  []string                                                                   // the folders a local feed may sit directly in
	simulate  func(context.Context, fwsim.Packet, map[string]bool) (fwsim.Result, error) // nil: pfread.Simulate

	link atomic.Pointer[net.UnixConn] // nil while no Core runs

	jobsMu sync.Mutex
	jobs   map[*net.UnixConn]bool // the Outpost's ends of the job links still served: Cores' and their workers'
}

// run keeps Core running until ctx ends, then stops it, or until Core spends its crash budget: then safe mode.
func (s *supervisor) run(ctx context.Context) {
	runtime.LockOSThread() // never unlocked: Core's parent-death signal follows the thread that forked it (pdeathsig.go)
	c, err := loadCrashes(s.crashFile)
	if err != nil {
		s.logf("the crash count in %s cannot be read, so it starts again: %v", s.crashFile, err)
	}
	for c.Safe == 0 {
		why := s.once(ctx)
		if ctx.Err() != nil {
			return
		}
		safe := c.exited(time.Now(), why)
		if err := c.save(s.crashFile); err != nil {
			s.logf("cannot keep the crash count in %s: %v", s.crashFile, err)
		}
		if safe {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.delay()):
		}
	}
	s.safe(ctx, c)
}

// safe is safe mode until ctx ends: Core runs pfB-DNS alone, started again however often it exits, as nothing else filters DNS.
// The job links of earlier Cores close, so a worker that outlived its Core runs no job and stops.
func (s *supervisor) safe(ctx context.Context, c crashes) {
	text := fmt.Sprintf("The pfBlockerNG service stopped %d times within %d minutes and now runs for DNS only (safe mode since %s). Last exit: %s. "+
		"pfB-DNS keeps filtering with the DNSBL on disk. No Update, firewall or settings change, hook, CrowdSec or HAProxy check runs. "+
		"Reset safe mode in Firewall > pfBlockerNG > General.",
		len(c.Exits), int(crashWindow.Minutes()), time.Unix(c.Safe, 0).Format(time.DateTime), c.Last)
	s.listeners.safeMode()
	s.jobsMu.Lock()
	for l := range s.jobs {
		_ = l.Close()
	}
	s.jobsMu.Unlock()
	again := crashes{} // the DNS-only Core's own exits
	suspended := c.Suspended != 0 && s.suspendEnforce(true)
	if suspended {
		text += enforceSuspended
	}
	s.logf("safe mode: %s", text)
	s.notice(text)
	for {
		why := s.once(ctx)
		if ctx.Err() != nil {
			return
		}
		first := again.Safe == 0
		spent := again.exited(time.Now(), why) && first
		if spent {
			text = fmt.Sprintf("The pfBlockerNG service keeps stopping in safe mode too, so DNS may not answer while pfB-DNS is enabled. Last exit: %s. "+
				"Reset safe mode in Firewall > pfBlockerNG > General, or turn pfB-DNS off in Firewall > pfBlockerNG > DNS.", why)
			if suspended {
				text += enforceSuspended
			}
		}
		now := (again.Safe != 0 || c.Suspended != 0) && !suspended && s.suspendEnforce(false) // one that fails is tried again at the next exit
		if now {
			suspended, c.Suspended = true, cmp.Or(c.Suspended, again.Safe)
			text += enforceSuspended
			if err := c.save(s.crashFile); err != nil {
				s.logf("cannot keep the crash count in %s: %v", s.crashFile, err)
			}
		}
		if spent || now {
			s.logf("safe mode: %s", text)
			s.notice(text)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(again.delay()):
		}
	}
}

const enforceSuspended = " Until then, Zero Trust rejects no connections, even in Reject mode."

// suspendEnforce has pfB-ZTA reject nothing until the Outpost starts again (#5744), and reports whether pf did it.
func (s *supervisor) suspendEnforce(announced bool) bool {
	ctx, cancel := context.WithTimeout(context.Background(), stopGrace)
	defer cancel()
	err := pf.suspendEnforce(ctx, announced)
	if err != nil {
		s.logf("pfB-ZTA: the mode Reject could not be suspended: %v", err)
	}
	return err == nil
}

// notice files text as the safe-mode notice through the settings program.
func (s *supervisor) notice(text string) {
	req, _ := json.Marshal(map[string]any{"version": 1, "op": "core_notice", "text": text})
	if _, err := s.listeners.settingsOp(req); err != nil {
		s.logf("the safe-mode notice could not be filed: %v", err)
	}
}

// once runs Core until it exits, and returns how it did; "" when ctx ended it.
func (s *supervisor) once(ctx context.Context) string {
	defer s.listeners.coreGone() // its gateway serves no more, or never did
	var cred *syscall.Credential
	if s.user != nil {
		var err error
		if cred, err = s.user.prepare(s.moveEarlier); err != nil {
			s.logf("Core not started: %v", err)
			return "Core not started: " + err.Error()
		}
	}
	mine, theirs, err := link.Pair()
	if err != nil {
		s.logf("cannot make Core's link: %v", err)
		return "cannot make Core's link: " + err.Error()
	}
	defer mine.Close()
	// Core's job requests go on a link of their own, which its workers share: only Core ever holds its end of the API link
	jobs, theirJobs, err := link.Pair()
	if err != nil {
		_ = theirs.Close()
		s.logf("cannot make Core's job link: %v", err)
		return "cannot make Core's job link: " + err.Error()
	}
	// served until the last holder of Core's end closes it: a worker that outlives Core still reaches the Outpost
	s.jobsMu.Lock()
	if s.jobs == nil {
		s.jobs = map[*net.UnixConn]bool{}
	}
	s.jobs[jobs] = true
	s.jobsMu.Unlock()
	go func() {
		serveJobs(jobs, pkgDir, localFeeds{dirs: s.feedDirs, cred: cred}, s.listeners, s.platform, s.logf)
		s.jobsMu.Lock()
		delete(s.jobs, jobs)
		s.jobsMu.Unlock()
	}()
	args := []string{"--link-fd", "3", "--jobs-fd", "4"}
	if s.listeners.inSafeMode() {
		args = append(args, "--dns-only")
	}
	cmd := exec.Command(s.core, append(args, s.args...)...)
	cmd.ExtraFiles = []*os.File{theirs, theirJobs}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr // daemon(8) -o: Core's lines go to the service log
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	dieWithParent(cmd.SysProcAttr)
	err = cmd.Start()
	_ = theirs.Close()
	_ = theirJobs.Close()
	if err != nil {
		s.logf("cannot start Core: %v", err)
		return "cannot start Core: " + err.Error()
	}
	s.link.Store(mine) // before the pid file: who finds that one can call Core (#5980)
	if err := writePID(s.pidfile, cmd.Process.Pid); err != nil {
		s.logf("cannot write %s: %v", s.pidfile, err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	why := ""
	select {
	case err = <-exited:
		why = "exit status 0" // a Core that exits on its own, even cleanly, counts
		if err != nil {
			why = err.Error()
		}
		s.logf("Core exited (%s)", why)
	case <-ctx.Done():
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(stopGrace):
			s.logf("Core ignored TERM for %v: KILL", stopGrace)
			_ = cmd.Process.Kill()
			<-exited
		}
	}
	s.link.Store(nil)
	_ = os.Remove(s.pidfile)
	return why
}

// moveEarlier runs `CORE --move-earlier CORE-ARGS...` as root, to its end: the moves Core cannot make as its own user (#4229).
func (s *supervisor) moveEarlier() error {
	cmd := exec.Command(s.core, append([]string{"--move-earlier"}, s.args...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{}
	dieWithParent(cmd.SysProcAttr)
	return cmd.Run()
}

// writePID replaces path whole, so a reader never sees it empty or half written.
func writePID(path string, pid int) error { return replaceFile(path, []byte(strconv.Itoa(pid)+"\n")) }

// replaceFile replaces path whole with data, mode 0644.
func replaceFile(path string, data []byte) error {
	tmp := path + ".tmp"
	err := os.WriteFile(tmp, data, 0o644)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// proxy forwards every request to Core, over a connection handed over with the caller's uid.
func (s *supervisor) proxy() http.Handler {
	core, _ := url.Parse("http://pfb-core")
	rp := &httputil.ReverseProxy{
		Rewrite:       func(r *httputil.ProxyRequest) { r.SetURL(core) },
		FlushInterval: -1, // a streamed body reaches the caller as Core writes it
		Transport: &http.Transport{
			DisableKeepAlives: true, // one handover per request: the uid sent with it stays true
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				c, _ := ctx.Value(callerKey{}).(caller)
				l := s.link.Load()
				if l == nil {
					return nil, errCoreDown
				}
				conn, err := link.Dial(l, c.uid)
				if err != nil {
					return nil, err
				}
				return unreadTail{conn}, nil
			},
		},
		// No answer at all: PHP reads that as Core unreachable (status 0), as when no socket existed. GetDNSStatus is the
		// exception (#4459): it answers that Core is not connected.
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.logf("cannot reach Core: %v", err)
			if r.URL.Path == "/v1/GetDNSStatus" {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"code":"unavailable","message":"Core not connected"}}`+"\n")
				return
			}
			panic(http.ErrAbortHandler)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Context().Value(callerKey{}).(caller)
		if c.err != nil {
			s.logf("refused a caller whose credential cannot be read: %v", c.err)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"code":"unauthenticated","message":"the caller's credential cannot be read"}}`+"\n")
			return
		}
		if r.URL.Path == "/v1/SettingsChanged" || r.URL.Path == "/v1/PlatformChanged" {
			ctx, cancel := context.WithTimeout(r.Context(), refreshWait)
			s.platform.refresh(ctx) // Core reads the platform document on this notice: it holds what PHP just changed
			if s.link.Load() == nil && r.URL.Path == "/v1/SettingsChanged" {
				select { // with no Core, PHP gives Unbound its port back itself once pfB-DNS is off: the kept sockets go first
				case <-s.listeners.join():
				case <-ctx.Done():
				}
			}
			cancel()
		}
		if r.URL.Path == "/v1/SimulateFirewall" {
			s.simulateFirewall(w, r)
			return
		}
		if r.URL.Path == "/v1/FilterReloaded" {
			if s.firewall != nil {
				s.firewall.rules.reloaded()
			}
			s.platform.ask() // an alias or a Schedule may have changed (#1621); Core is told once the facts are read
		}
		// Without it, net/http closes the caller's body once the reply starts. Core can answer before the transport has read that body to
		// its end, and the read that then fails makes the transport drop Core's connection with the rest of the reply on it (#5818).
		_ = http.NewResponseController(w).EnableFullDuplex()
		rp.ServeHTTP(w, r)
	})
}

// simulateFirewall answers the Outpost's own read-only method (#5138): what pf, with the rules it has loaded now, would do with the
// first packet of a new connection. The body is an fwsim.Packet, and with Tables what to suppose of pf's tables (pfread.Simulate); the answer is
// an fwsim.Result. Like Core it serves root alone, by POST.
func (s *supervisor) simulateFirewall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, code, message string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
	}
	if c, ok := r.Context().Value(callerKey{}).(caller); !ok || c.uid != 0 {
		s.logf("refused a caller of uid %d (known: %v) of SimulateFirewall: it serves root alone", c.uid, ok)
		fail(http.StatusUnauthorized, "unauthenticated", "the caller is not the local privileged process this API serves")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(http.StatusMethodNotAllowed, "method_not_allowed", "methods are called with POST")
		return
	}
	var p struct {
		fwsim.Packet
		Tables map[string]bool
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	err := dec.Decode(&p)
	if err == io.EOF {
		err = errors.New("the body holds no packet")
	} else if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("the body is one packet and nothing after it")
	}
	if err != nil {
		fail(http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	simulate := s.simulate
	if simulate == nil {
		simulate = pfread.Simulate
	}
	res, err := simulate(r.Context(), p.Packet, p.Tables)
	switch {
	case errors.Is(err, pfread.ErrUnavailable):
		fail(http.StatusServiceUnavailable, "unavailable", err.Error())
	case errors.Is(err, pfread.ErrInternal):
		s.logf("SimulateFirewall: %v", err)
		fail(http.StatusInternalServerError, "internal", err.Error())
	case err != nil:
		fail(http.StatusBadRequest, "invalid_argument", err.Error())
	default:
		_ = json.NewEncoder(w).Encode(res)
	}
}

// callCore calls a method of the running Core as the Outpost itself, and returns the answer's HTTP status.
func (s *supervisor) callCore(ctx context.Context, method string, body []byte) (int, error) {
	l := s.link.Load()
	if l == nil {
		return 0, errCoreDown
	}
	c := http.Client{Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return link.Dial(l, uint32(os.Getuid())) }}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pfb-core/v1/"+method, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, resp.Body.Close()
}

var errCoreDown = errors.New("Core is not running")

// unreadTail drops what Core no longer reads. Core may answer and close before the request body is through (it refuses a
// caller unread), and that answer is what the caller must get; a Core that died unanswered still reads as EOF.
type unreadTail struct{ net.Conn }

func (c unreadTail) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if errors.Is(err, syscall.EPIPE) { // Linux and pfSense CE 2.8 alike (smoke: the 404 before a large body)
		return len(b), nil
	}
	return n, err
}
