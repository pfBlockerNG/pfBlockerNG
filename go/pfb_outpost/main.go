// Command pfb-outpost is pfBlockerNG's root process on pfSense (#4303). It owns the API socket that PHP calls and runs Core
// as its child; Core keeps no listening socket. Every request is reverse-proxied to Core: the Outpost reads the caller's
// kernel credential, makes a socketpair per request and hands one end to Core over the link (go/internal/link) with that
// uid, so Core's own admission stays as it was. Standard library only.
//
//	pfb-outpost --socket PATH --core PATH --core-pidfile PATH [--tls-pem PATH] -- CORE-ARGS...
//
// --socket       the API's Unix socket: its folder is made 0700 and the socket 0600
// --core         Core's program, run as `CORE --link-fd 3 --jobs-fd 4 CORE-ARGS...` with the API link as fd 3 and the job link as fd 4
// --core-pidfile receives Core's pid while it runs (pfB-DNS's ready check compares its own marker with it)
// --tls-pem      pfB-DNS's certificate file (the chain, then the key), root's alone: read for, and handed with, each listener
// answer while a DoT, DoH or DoQ socket is wanted
//
// Core that exits is started again 5 s later, as daemon(8) -R 5 did. Core dies with the Outpost: it reads EOF on the link
// and stops, or, while it still starts, gets TERM from the kernel (parent-death signal). TERM or INT: the Outpost stops
// taking connections, sends Core TERM, waits up to 4 s (below the rc script's KILL at 5 s), KILLs it, removes the socket
// and the pidfile and exits 0. Exit 2 is a usage error, 1 a socket it cannot listen on.
package main

import (
	"context"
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
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/peercred"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/unixsock"
)

var (
	restartDelay = 5 * time.Second // a test shortens it
	stopGrace    = 4 * time.Second
	ownSignals   bool           // main sets it: run then owns TERM and INT
	peerUID      = peercred.UID // a test reads callers of many uids without root
)

func main() {
	ownSignals = true
	os.Exit(run(context.Background(), os.Args[1:], os.Stderr))
}

const usage = "pfb-outpost: usage: pfb-outpost --socket PATH --core PATH --core-pidfile PATH [--tls-pem PATH] -- CORE-ARGS..."

func run(ctx context.Context, args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("pfb-outpost", flag.ContinueOnError)
	fl.SetOutput(stderr)
	socket := fl.String("socket", "", "the API's Unix socket")
	core := fl.String("core", "", "Core's program")
	pidfile := fl.String("core-pidfile", "", "receives Core's pid while it runs")
	pem := fl.String("tls-pem", "", "pfB-DNS's certificate file")
	// Core's flags follow a "--": the Outpost never reads them as its own
	if err := fl.Parse(args); err != nil || *socket == "" || *core == "" || *pidfile == "" ||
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
	ln, err := unixsock.Listen(*socket)
	if err != nil {
		logger.Printf("cannot listen on %s: %v", *socket, err)
		return 1
	}
	s := &supervisor{core: *core, args: coreArgs, pidfile: *pidfile, logf: logger.Printf, listeners: newListeners(pkgDir, filepath.Dir(*socket), *pem, logger.Printf)}
	s.listeners.hook = "/var/unbound/pfb_core_include.inc" // pfSense's regeneration runs /var/unbound/<python_script>_include.inc
	go s.listeners.watch(ctx.Done())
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
	s.listeners.stop() // Core is gone: Unbound gets port 53 back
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
	logf      func(string, ...any)
	listeners *listeners

	link atomic.Pointer[net.UnixConn] // nil while no Core runs
}

// run keeps Core running until ctx ends, then stops it.
func (s *supervisor) run(ctx context.Context) {
	runtime.LockOSThread() // never unlocked: Core's parent-death signal follows the thread that forked it (pdeathsig.go)
	for {
		s.once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(restartDelay):
		}
	}
}

func (s *supervisor) once(ctx context.Context) {
	defer s.listeners.coreGone() // its gateway serves no more, or never did: Unbound answers until the next Core takes over
	mine, theirs, err := link.Pair()
	if err != nil {
		s.logf("cannot make Core's link: %v", err)
		return
	}
	defer mine.Close()
	// Core's job requests go on a link of their own, which its workers share: only Core ever holds its end of the API link
	jobs, theirJobs, err := link.Pair()
	if err != nil {
		_ = theirs.Close()
		s.logf("cannot make Core's job link: %v", err)
		return
	}
	// served until the last holder of Core's end closes it: a worker that outlives Core still reaches the Outpost
	go serveJobs(jobs, pkgDir, s.core, s.listeners, s.logf)
	cmd := exec.Command(s.core, append([]string{"--link-fd", "3", "--jobs-fd", "4"}, s.args...)...)
	cmd.ExtraFiles = []*os.File{theirs, theirJobs}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr // daemon(8) -o: Core's lines go to the service log
	cmd.SysProcAttr = &syscall.SysProcAttr{}
	dieWithParent(cmd.SysProcAttr)
	err = cmd.Start()
	_ = theirs.Close()
	_ = theirJobs.Close()
	if err != nil {
		s.logf("cannot start Core: %v", err)
		return
	}
	if err := writePID(s.pidfile, cmd.Process.Pid); err != nil {
		s.logf("cannot write %s: %v", s.pidfile, err)
	}
	s.link.Store(mine)
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err = <-exited:
		s.logf("Core exited (%v); starting it again in %v", err, restartDelay)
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
}

// writePID replaces path whole, so a reader never sees it empty or half written.
func writePID(path string, pid int) error {
	tmp := path + ".tmp"
	err := os.WriteFile(tmp, []byte(strconv.Itoa(pid)+"\n"), 0o644)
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
		// No answer at all: PHP reads that as Core unreachable (status 0), as when no socket existed.
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) {
			s.logf("cannot reach Core: %v", err)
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
		rp.ServeHTTP(w, r)
	})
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
