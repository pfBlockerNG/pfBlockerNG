package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// listeners binds every pfB-DNS and SPOA listener (#4303) from config.xml and the live interface addresses, read through its own
// settings job ({"op":"listeners"}), never from a request, and hands them to Core. It keeps a copy of each socket it bound: a
// reconcile binds only what it lacks and closes what is no longer wanted, so unchanged listeners keep their sockets. One
// reconcile runs at a time; every request that comes meanwhile waits for one shared run after it, so a burst costs at most two.
//
// DNS listeners exist only while Core's gateway serves (ListenersUp until ListenersDown or Core's exit). In Standalone the
// Outpost stops Unbound before it binds, while Core serves, and starts it again (as config.xml has it) once Core no longer does.
type listeners struct {
	settings func(req []byte) ([]byte, error) // runs the settings job: one JSON request, its JSON reply
	logf     func(string, ...any)
	group    func() (int, bool) // the gid a unix: SPOA socket belongs to (www), so HAProxy reaches it

	mu       sync.Mutex // the state below
	serving  bool       // Core's gateway serves: DNS listeners are wanted
	held     map[string]*os.File
	refused  map[string]string
	err      string // the last reconcile that could not read its inputs
	tookOver bool   // the Outpost stopped Unbound

	runMu   sync.Mutex // running, next
	running bool
	next    chan struct{} // closed when the run that follows the one in progress ends; nil when none is asked for
}

func newListeners(dir string, logf func(string, ...any)) *listeners {
	program := filepath.Join(dir, "pfb_core_settings.sh")
	return &listeners{logf: logf, held: map[string]*os.File{}, group: wwwGroup,
		settings: func(req []byte) ([]byte, error) { return runSettings(program, req) }}
}

// runSettings runs the settings program as a settings job of the Outpost's own, queued with Core's and never signalled.
func runSettings(program string, req []byte) ([]byte, error) {
	after, done := nextSettingsTurn()
	defer close(done)
	if after != nil {
		<-after
	}
	var out, errOut bytes.Buffer
	cmd := exec.Command(program)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(req), &out, &errOut
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(errOut.String()))
	}
	return out.Bytes(), nil
}

// wwwGroup is the www group's id: HAProxy's, which reaches a unix: SPOA socket through its group.
func wwwGroup() (int, bool) {
	g, err := user.LookupGroup("www")
	if err != nil {
		return 0, false
	}
	gid, err := strconv.Atoi(g.Gid)
	return gid, err == nil
}

// inputs are the settings job's listeners op: the pfbdns projection, pfB-DNS's and pfBlockerNG's switches, the SPOA address
// ("" when no SPOA check is on) and the platform's DNS data.
type inputs struct {
	PfbDNS  dnslisten.Settings `json:"pfbdns"`
	On      bool               `json:"pfbDns"`
	Enabled bool               `json:"enabled"`
	SPOA    string             `json:"spoa"`
	Facts   dnslisten.Facts    `json:"dns"`
}

func (l *listeners) read() (inputs, error) {
	out, err := l.settings([]byte(`{"version":1,"op":"listeners"}`))
	if err != nil {
		return inputs{}, err
	}
	var reply struct {
		Version   int     `json:"version"`
		Listeners *inputs `json:"listeners"`
		Error     *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	switch err := json.Unmarshal(out, &reply); {
	case err != nil:
		return inputs{}, fmt.Errorf("the settings job's reply is no JSON object: %w", err)
	case reply.Error != nil:
		return inputs{}, fmt.Errorf("the settings job answered %s: %s", reply.Error.Code, reply.Error.Message)
	case reply.Version != 1 || reply.Listeners == nil:
		return inputs{}, errors.New("the settings job's reply holds no listeners")
	}
	return *reply.Listeners, nil
}

// unbound stops or starts the platform's Unbound through the settings job.
func (l *listeners) unbound(action string) {
	out, err := l.settings([]byte(`{"version":1,"op":"unbound","action":"` + action + `"}`))
	var reply struct {
		Error *struct{ Message string } `json:"error"`
	}
	if err == nil && json.Unmarshal(out, &reply) == nil && reply.Error != nil {
		err = errors.New(reply.Error.Message)
	}
	if err != nil {
		l.logf("Unbound could not be %s: %v", map[string]string{"stop": "stopped", "start": "started again"}[action], err)
	}
}

// ask is a listener request from Core (link.Listeners, ListenersUp, ListenersDown): the reconcile it asks for, then every
// socket held.
func (l *listeners) ask(name string) (link.Bound, []*os.File) {
	switch name {
	case link.ListenersUp, link.ListenersDown:
		l.mu.Lock()
		l.serving = name == link.ListenersUp
		l.mu.Unlock()
	}
	l.reconcile()
	return l.bound()
}

// coreGone is Core's exit: its gateway serves no more.
func (l *listeners) coreGone() {
	l.mu.Lock()
	serving := l.serving
	l.serving = false
	l.mu.Unlock()
	if serving {
		l.reconcile()
	}
}

// reconcile has the listeners match the settings: it waits for a run that starts after it was asked for, which it shares with
// every request that comes before that run starts.
func (l *listeners) reconcile() { <-l.join() }

// join asks for a reconcile and returns the end of the run that serves it.
func (l *listeners) join() <-chan struct{} {
	l.runMu.Lock()
	wait := l.next
	if wait == nil {
		wait = make(chan struct{})
		l.next = wait
		if !l.running {
			l.running = true
			go l.loop()
		}
	}
	l.runMu.Unlock()
	return wait
}

func (l *listeners) loop() {
	for {
		l.runMu.Lock()
		done := l.next
		l.next = nil
		if done == nil {
			l.running = false
			l.runMu.Unlock()
			return
		}
		l.runMu.Unlock()
		l.run()
		close(done)
	}
}

// want is one socket the settings ask for.
type want struct {
	kind, addr string // a socket's kind and address (link.Socket)
	bind       func() (*os.File, error)
}

// run is one reconcile.
func (l *listeners) run() {
	in, err := l.read()
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		// what is held stays as it is: the next reconcile that reads its inputs decides
		l.err = err.Error()
		l.logf("the listeners could not be read: %v", err)
		return
	}
	l.err = ""
	var plan *dnslisten.Plan
	if l.serving {
		var warnings []string
		plan, warnings = dnslisten.PlanOf(dnslisten.Inputs{PfbDNS: in.PfbDNS, On: in.On, Enabled: in.Enabled}, &in.Facts)
		_ = warnings // Core logs them: it derives the same plan
	}
	standalone := plan != nil && plan.Standalone
	if standalone {
		// before port 53 is bound; again on each reconcile, as pfSense may start Unbound again (an interface event)
		l.unbound("stop")
		l.tookOver = true
	}
	wants, refused := l.wants(plan, in.SPOA)
	for key, f := range l.held {
		if !slices.ContainsFunc(wants, func(w want) bool { return w.kind+" "+w.addr == key }) {
			l.drop(key, f)
		}
	}
	for _, w := range wants {
		key := w.kind + " " + w.addr
		if _, ok := l.held[key]; ok {
			continue
		}
		f, err := w.bind()
		if err != nil {
			if w.kind == "udp" || w.kind == "tcp" {
				key = "udp+tcp " + w.addr
			}
			if _, logged := refused[key]; !logged {
				l.logf("%v", err)
				refused[key] = dnslisten.Reason(err)
			}
			continue
		}
		l.held[key] = f
	}
	l.refused = refused
	if l.tookOver && !standalone {
		l.tookOver = false
		l.unbound("start")
	}
}

// wants are the sockets plan (nil: no DNS) and the SPOA address ask for, each with its bind; refused are the plan's listeners
// that cannot be named.
func (l *listeners) wants(plan *dnslisten.Plan, spoa string) ([]want, map[string]string) {
	var out []want
	refused := map[string]string{}
	if plan != nil {
		for _, w := range plan.Wants() {
			ap, err := dnslisten.BindAddr(w.Host, w.Port)
			if err != nil {
				l.logf("%v", err)
				continue
			}
			addr := ap.String()
			switch w.Kind {
			case "udp+tcp":
				// one bind makes both: they share the port, and are bound and closed together
				var pair [2]*os.File
				var pairErr error
				bindPair := func(i int) func() (*os.File, error) {
					return func() (*os.File, error) {
						if pair[i] == nil && pairErr == nil {
							tcp, udp, err := dnslisten.ListenPlain(w.Host, w.Port)
							if pairErr = err; err == nil {
								pair[0], pairErr = socketFile(tcp)
								if pairErr == nil {
									pair[1], pairErr = socketFile(udp)
								}
							}
						}
						return pair[i], pairErr
					}
				}
				out = append(out, want{"tcp", addr, bindPair(0)}, want{"udp", addr, bindPair(1)})
			case "doq":
				out = append(out, want{w.Kind, addr, func() (*os.File, error) {
					c, err := dnslisten.ListenUDP(w.Host, w.Port)
					if err != nil {
						return nil, err
					}
					return socketFile(c)
				}})
			default:
				out = append(out, want{w.Kind, addr, func() (*os.File, error) {
					ln, err := dnslisten.ListenTCP(w.Host, w.Port)
					if err != nil {
						return nil, err
					}
					return socketFile(ln)
				}})
			}
		}
	}
	if spoa != "" {
		out = append(out, want{"spoa", spoa, func() (*os.File, error) { return l.bindSPOA(spoa) }})
	}
	return out, refused
}

// socketFile is a bound socket as a file of its own; the socket itself is closed.
func socketFile(c interface {
	File() (*os.File, error)
	Close() error
}) (*os.File, error) {
	f, err := c.File()
	_ = c.Close()
	return f, err
}

// bindSPOA binds the SPOA address: a loopback TCP address, or unix:PATH, an absolute clean path whose socket (an earlier one is
// replaced, anything else refused) is 0660 and belongs to the www group.
func (l *listeners) bindSPOA(spec string) (*os.File, error) {
	if path, ok := strings.CutPrefix(spec, "unix:"); ok {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, fmt.Errorf("SPOA: %q is no clean absolute path", path)
		}
		if info, err := os.Lstat(path); err == nil {
			if info.Mode()&fs.ModeSocket == 0 {
				return nil, fmt.Errorf("SPOA: %s exists and is not a socket", path)
			}
			_ = os.Remove(path)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("SPOA: %w", err)
		}
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			return nil, fmt.Errorf("SPOA: %w", err)
		}
		ln.SetUnlinkOnClose(false) // Core serves it after the Outpost's copy closes; the next bind replaces it
		if gid, ok := l.group(); ok {
			err = os.Chown(path, -1, gid)
		}
		if err == nil {
			err = os.Chmod(path, 0o660)
		}
		if err != nil {
			_ = ln.Close()
			_ = os.Remove(path)
			return nil, fmt.Errorf("SPOA: %w", err)
		}
		return socketFile(ln)
	}
	ap, err := netip.ParseAddrPort(spec)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, fmt.Errorf("SPOA: %q is no loopback address and port, nor unix:PATH", spec)
	}
	ln, err := dnslisten.ListenTCP(ap.Addr().String(), int(ap.Port()))
	if err != nil {
		return nil, fmt.Errorf("SPOA: %w", err)
	}
	return socketFile(ln)
}

// bound is every socket held, each with a descriptor of its own for the answer, and the refusals.
func (l *listeners) bound() (link.Bound, []*os.File) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := link.Bound{Refused: l.refused, Err: l.err}
	var files []*os.File
	keys := make([]string, 0, len(l.held))
	for k := range l.held {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		f, err := dup(l.held[key])
		if err != nil {
			l.logf("cannot hand %s over: %v", key, err)
			continue
		}
		kind, addr, _ := strings.Cut(key, " ")
		b.Sockets = append(b.Sockets, link.Socket{Kind: kind, Addr: addr})
		files = append(files, f)
	}
	return b, files
}

// dup is a close-on-exec copy of f, made under ForkLock so that no program started meanwhile inherits it.
func dup(f *os.File) (*os.File, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := link.FD(f)
	if err == nil {
		fd, err = syscall.Dup(fd)
	}
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), f.Name()), nil
}

// closeAll closes what the Outpost holds and gives Unbound back: the Outpost stops.
func (l *listeners) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, f := range l.held {
		l.drop(key, f)
	}
	if l.tookOver {
		l.tookOver = false
		l.unbound("start")
	}
}

// drop closes the Outpost's copy of the socket key and forgets it; a unix: SPOA socket's path goes with it.
func (l *listeners) drop(key string, f *os.File) {
	_ = f.Close()
	delete(l.held, key)
	if path, ok := strings.CutPrefix(key, "spoa unix:"); ok {
		_ = os.Remove(path)
	}
}
