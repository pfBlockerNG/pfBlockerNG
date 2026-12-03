// Command pfb-outpost is pfBlockerNG's root process on pfSense (#4303). It owns the API socket that PHP calls and runs Core
// as its child; Core keeps no listening socket. Every request is reverse-proxied to Core: the Outpost reads the caller's
// kernel credential, makes a socketpair per request and hands one end to Core over the link (go/internal/link) with that
// uid, so Core's own admission stays as it was. Standard library only.
//
//	pfb-outpost --socket PATH --core PATH --core-pidfile PATH -- CORE-ARGS...
//
// --socket       the API's Unix socket: its folder is made 0700 and the socket 0600
// --core         Core's program, run as `CORE --link-fd 3 CORE-ARGS...` with the link as fd 3
// --core-pidfile receives Core's pid while it runs (pfB-DNS's ready check compares its own marker with it)
//
// Core that exits is started again 5 s later, as daemon(8) -R 5 did. Core dies with the Outpost: it reads EOF on the link,
// and the kernel sends it TERM (parent-death signal, where the system has one). TERM or INT: the Outpost stops taking
// connections, sends Core TERM, waits up to 4 s (below the rc script's KILL at 5 s), KILLs it, removes the socket and the
// pidfile and exits 0. Exit 2 is a usage error, 1 a socket it cannot listen on.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/peercred"
)

var (
	restartDelay = 5 * time.Second // a test shortens it
	stopGrace    = 4 * time.Second
	ownSignals   bool // main sets it: run then owns TERM and INT
)

func main() {
	ownSignals = true
	os.Exit(run(context.Background(), os.Args[1:], os.Stderr))
}

const usage = "pfb-outpost: usage: pfb-outpost --socket PATH --core PATH --core-pidfile PATH -- CORE-ARGS..."

func run(ctx context.Context, args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("pfb-outpost", flag.ContinueOnError)
	fl.SetOutput(stderr)
	socket := fl.String("socket", "", "the API's Unix socket")
	core := fl.String("core", "", "Core's program")
	pidfile := fl.String("core-pidfile", "", "receives Core's pid while it runs")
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
	ln, err := listen(*socket)
	if err != nil {
		logger.Printf("cannot listen on %s: %v", *socket, err)
		return 1
	}
	s := &supervisor{core: *core, args: coreArgs, pidfile: *pidfile, logf: logger.Printf}
	srv := &http.Server{
		Handler:           s.proxy(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uid, err := peercred.UID(c.(*net.UnixConn))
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
	_ = srv.Close() // closing the listener removes the socket
	logger.Printf("stopped")
	return code
}

// listen makes the socket's folder private (0700) and listens with the socket 0600, replacing one an earlier run left.
func listen(socket string) (*net.UnixListener, error) {
	dir := filepath.Dir(socket)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !info.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s is not a folder of the Outpost's user", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", socket)
		}
		if err := os.Remove(socket); err != nil {
			return nil, fmt.Errorf("cannot replace the old socket: %w", err)
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

type callerKey struct{}

type caller struct {
	uid uint32
	err error
}

// supervisor runs Core and holds the Outpost's end of its current link.
type supervisor struct {
	core    string
	args    []string
	pidfile string
	logf    func(string, ...any)

	mu   sync.Mutex
	link *net.UnixConn // nil while no Core runs
}

func (s *supervisor) current() *net.UnixConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.link
}

func (s *supervisor) set(l *net.UnixConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.link = l
}

// run keeps Core running until ctx ends, then stops it.
func (s *supervisor) run(ctx context.Context) {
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
	mine, theirs, err := link.Pair()
	if err != nil {
		s.logf("cannot make Core's link: %v", err)
		return
	}
	defer mine.Close()
	cmd := exec.Command(s.core, append([]string{"--link-fd", "3"}, s.args...)...)
	cmd.ExtraFiles = []*os.File{theirs}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr // daemon(8) -o: Core's lines go to the service log
	cmd.SysProcAttr = &syscall.SysProcAttr{}
	dieWithParent(cmd.SysProcAttr)
	err = cmd.Start()
	_ = theirs.Close()
	if err != nil {
		s.logf("cannot start Core: %v", err)
		return
	}
	if err := os.WriteFile(s.pidfile, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o644); err != nil {
		s.logf("cannot write %s: %v", s.pidfile, err)
	}
	s.set(mine)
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
	s.set(nil)
	_ = os.Remove(s.pidfile)
}

// proxy forwards every request to Core, over a connection handed over with the caller's uid.
func (s *supervisor) proxy() http.Handler {
	core, _ := url.Parse("http://pfb-core")
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(core)
			r.Out.Host = r.In.Host
		},
		FlushInterval: -1, // a streamed body reaches the caller as Core writes it
		Transport: &http.Transport{
			DisableKeepAlives: true, // one handover per request: the uid sent with it stays true
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				c, _ := ctx.Value(callerKey{}).(caller)
				l := s.current()
				if l == nil {
					return nil, errCoreDown
				}
				return link.Dial(l, c.uid)
			},
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.logf("cannot reach Core: %v", err)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"code":"unavailable","message":"Core is not running"}}`+"\n")
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, _ := r.Context().Value(callerKey{}).(caller); c.err != nil {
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
