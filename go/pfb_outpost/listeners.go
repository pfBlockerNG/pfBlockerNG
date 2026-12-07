package main

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"golang.org/x/sys/unix"
)

// listeners binds every pfB-DNS and SPOA listener (#4303) from config.xml and the live interface addresses, read through its own
// settings job ({"op":"listeners"}), never from a request, and hands them to Core. It keeps a copy of each socket it bound: a
// reconcile binds only what it lacks and closes what is no longer wanted, so unchanged listeners keep their sockets. One
// reconcile runs at a time; every request that comes meanwhile waits for one shared run after it, so a burst costs at most two.
//
// DNS listeners exist only while Core's gateway serves (ListenersUp until ListenersDown or Core's exit), and only an Up decides
// them: the gateway restarts for a change it serves, and its Up comes after. At that Up, once it bound plain DNS, the Outpost stops
// Unbound (Standalone) or moves the Resolver to loopback (Unbound mode, at runtime: config.xml keeps it on its port), and once Core no
// longer serves it starts Unbound again as config.xml has it, which needs no settings. A Resolver that cannot be moved keeps its port:
// the DNS listeners are refused with the reason. While it has Unbound moved, its takeover record names the interfaces pfB-DNS serves and
// Unbound's backend, it holds the record's lock file locked, and its Resolver hook (pfb_core_include.inc) moves the Resolver at every
// regeneration of Unbound, the move's own and pfSense's, with the grants pfSense writes for those interfaces then; pfSense runs the hook
// once per PHP process, so the Outpost moves a later regeneration of the same process again (recheck).
//
// An answer that holds or refuses a DoT, DoH or DoQ socket carries pfB-DNS's certificate file as it is then, read as root: Core never reads
// the root-only key, and a renewal written to the file reaches Core with its next request.
type listeners struct {
	settings func(req []byte) ([]byte, error) // runs the settings job: one JSON request, its JSON reply
	logf     func(string, ...any)
	pem      string             // pfB-DNS's certificate file (the chain, then the key); "": none was given
	taken    string             // the takeover record: it exists while the Outpost has Unbound stopped or moved, so that its successor gives it back
	hook     string             // where the Resolver hook is staged (/var/unbound/pfb_core_include.inc); "": nowhere
	group    func() (int, bool) // the gid a unix: SPOA socket belongs to (www), so HAProxy reaches it

	mu       sync.Mutex // the state below
	certWhy  string     // the last reason the file could not be handed over, logged once
	serving  bool       // Core's gateway serves: DNS listeners are wanted
	up       bool       // an Up waits for its run, which decides the DNS listeners
	gen      uint64     // counts Up and Down
	held     map[string]*os.File
	refused  map[string]string
	err      string   // the last reconcile that could not read its inputs
	tookOver bool     // the Outpost stopped or moved Unbound (taken exists)
	lock     *os.File // the takeover record's lock file, locked while the Outpost holds Unbound (take)
	moved    takeover // the takeover Unbound was last moved with; zero: none since Unbound was given back
	closed   bool     // the Outpost stopped: a reconcile still running binds and stops nothing

	runMu   sync.Mutex // running, next
	running bool
	next    chan struct{} // closed when the run that follows the one in progress ends; nil when none is asked for
}

// newListeners runs the settings program in dir, keeps its own state in runDir and hands the certificate file pem.
func newListeners(dir, runDir, pem string, logf func(string, ...any)) *listeners {
	program := filepath.Join(dir, "pfb_core_settings.sh")
	l := &listeners{logf: logf, pem: pem, held: map[string]*os.File{}, group: wwwGroup, taken: filepath.Join(runDir, "unbound.taken"),
		settings: func(req []byte) ([]byte, error) { return runSettings(program, req) }}
	_, err := os.Stat(l.taken)
	l.tookOver = err == nil // a predecessor that died with Unbound stopped or moved
	return l
}

// runSettings runs the settings program as a settings job of the Outpost's own, queued with Core's and never signalled.
func runSettings(program string, req []byte) ([]byte, error) {
	after, done := settingsTurn.next()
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

// unbound stops, moves or starts the platform's Unbound through the settings job: why it did not, nil when it did. A move with
// regenerate regenerates Unbound even when it already runs moved: the takeover changed.
func (l *listeners) unbound(action string, regenerate bool) error {
	req, _ := json.Marshal(map[string]any{"version": 1, "op": "unbound", "action": action, "regenerate": regenerate})
	err := l.settingsOp(req)
	if err != nil {
		l.logf("Unbound could not be %s: %v", map[string]string{"stop": "stopped", "move": "moved", "start": "started again"}[action], err)
	}
	return err
}

// settingsOp runs the settings job's op req: why it failed, nil when it did not.
func (l *listeners) settingsOp(req []byte) error {
	out, err := l.settings(req)
	var reply struct {
		Error *struct{ Message string } `json:"error"`
	}
	if err == nil && json.Unmarshal(out, &reply) == nil && reply.Error != nil {
		err = errors.New(reply.Error.Message)
	}
	return err
}

//go:embed pfb_core_include.inc
var hookSource string

// takeover is what the Resolver hook moves the Resolver with at every regeneration: the interfaces pfB-DNS serves (pfSense grants them),
// Unbound's backend port and the loopback address it listens on for pfB-DNS. Its zero value moves nothing.
type takeover struct {
	Interfaces []string `json:"interfaces,omitempty"`
	Port       string   `json:"port,omitempty"`
	Loopback   string   `json:"loopback,omitempty"`
}

// takeoverOf is the takeover for plan, read from in: pfB-DNS's plain DNS interface list and the lists of the TLS transports it
// serves, where its clients arrive, and the backend Core forwards to (its defaults when the platform names none).
func takeoverOf(in inputs, plan *dnslisten.Plan) takeover {
	list := dnslisten.SplitTokens(in.PfbDNS.Text("interfaces"))
	for _, t := range []string{"dot", "doh", "doq"} {
		for _, name := range dnslisten.SplitTokens(in.PfbDNS.Text(t + "Interfaces")) {
			if plan.TLS[t] && !slices.Contains(list, name) {
				list = append(list, name)
			}
		}
	}
	return takeover{Interfaces: list, Port: cmp.Or(in.Facts.Resolver.BackendPort, "5353"),
		Loopback: cmp.Or(in.Facts.Resolver.Loopback, "127.0.0.1")}
}

// take keeps the takeover record holding t (its zero value: none). The record is replaced whole, by rename, so a hook reads the old one
// or the new one; the takeover is live while the Outpost holds the record's lock file (<record>.lock) locked, which the kernel drops with
// the Outpost, so a record a crash or a reboot left moves nothing. A lock it cannot take (a predecessor still holds it) is tried again
// at the next take.
func (l *listeners) take(t takeover) {
	if l.lock == nil {
		f, err := os.OpenFile(l.taken+".lock", os.O_RDWR|os.O_CREATE, 0o644)
		if err == nil {
			// a hook holds it shared only while it checks it: a second is plenty
			for range 100 {
				if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err == nil {
				l.lock = f
			} else {
				_ = f.Close()
			}
		}
		if err != nil {
			l.logf("cannot lock the takeover record: %v", err)
		}
	}
	b, _ := json.Marshal(t)
	tmp := l.taken + ".new"
	err := os.WriteFile(tmp, b, 0o644)
	if err == nil {
		err = os.Rename(tmp, l.taken)
	}
	if err != nil {
		_ = os.Remove(tmp)
		l.logf("cannot record that Unbound is taken over: %v", err)
	}
}

// stageHook writes the Resolver hook where pfSense's regeneration runs it, naming the takeover record.
func (l *listeners) stageHook() {
	if l.hook == "" {
		return
	}
	src := []byte(strings.ReplaceAll(hookSource, "'@TAKEN@'", "'"+strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(l.taken)+"'"))
	if old, err := os.ReadFile(l.hook); err == nil && bytes.Equal(old, src) {
		return
	}
	// written beside it and renamed over it: pfSense lints the hook, then require_once's it, and must never read it half written
	tmp := l.hook + ".new"
	err := os.WriteFile(tmp, src, 0o644)
	if err == nil {
		err = os.Rename(tmp, l.hook)
	}
	if err != nil {
		_ = os.Remove(tmp)
		l.logf("cannot stage the Resolver hook: %v", err)
	}
}

// proxyMarker is the first line of the clause the Resolver hook gives the moved Resolver (pfblockerng.inc's PFB_DNS_PROXY_MARKER).
const proxyMarker = "# pfBlockerNG DNS proxy"

// watch rechecks unbound.conf each second, as the platform source walks its ACL, until stop.
func (l *listeners) watch(stop <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			l.recheck()
		}
	}
}

// recheck moves Unbound again when pfSense regenerated unbound.conf without the hook's clause while the Outpost has it moved. pfSense
// require_once's the hook, so a second services_unbound_configure() in one PHP process (rc.linkup, an interface apply, pfB-DNS's VIP
// apply) generates the Resolver as config.xml has it, and Unbound binds the wildcard :53 and :853 beside pfB-DNS's sockets. The move
// is an Up's run that regenerates, in a process of its own; a refused move gives Unbound back, as at an Up.
func (l *listeners) recheck() {
	l.mu.Lock()
	again := false
	if l.hook != "" && l.serving && l.moved.Port != "" {
		conf, err := os.ReadFile(filepath.Join(filepath.Dir(l.hook), "unbound.conf"))
		if again = err == nil && !bytes.Contains(conf, []byte(proxyMarker)); again {
			l.logf("pfSense regenerated the DNS Resolver without pfB-DNS's Resolver hook; moving it again")
			l.moved, l.up = takeover{}, true
		}
	}
	l.mu.Unlock()
	if again {
		l.reconcile()
	}
}

// ask is a listener request from Core (link.Listeners, ListenersUp, ListenersDown): the reconcile it asks for, then every
// socket held, and for an Up that starts the gateway serving, the count of Ups and Downs it makes (0 otherwise: undoUp's).
func (l *listeners) ask(name string) (link.Bound, []*os.File, uint64) {
	l.mu.Lock()
	var gen uint64
	if name == link.ListenersUp || name == link.ListenersDown {
		l.gen++
		if name == link.ListenersUp && !l.serving {
			gen = l.gen
		}
		l.serving = name == link.ListenersUp
		l.up = l.serving
	}
	l.mu.Unlock()
	l.reconcile()
	b, files := l.bound()
	return b, files, gen
}

// undoUp is an Up that started the gateway serving whose answer Core never received (it exited, or gave up waiting), unless an
// Up or Down came since. An Up while the gateway already serves (its rebound check) is never undone: it serves on its sockets.
func (l *listeners) undoUp(gen uint64) {
	l.mu.Lock()
	undo := gen != 0 && l.gen == gen && l.serving
	if undo {
		l.serving, l.up = false, false
	}
	l.mu.Unlock()
	if undo {
		l.reconcile()
	}
}

// coreGone is Core's exit: its gateway serves no more.
func (l *listeners) coreGone() {
	l.mu.Lock()
	release := l.serving || l.tookOver
	l.serving, l.up = false, false
	l.mu.Unlock()
	if release {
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

// run is one reconcile. With Core's gateway stopped, the DNS listeners go and Unbound comes back first: that needs no settings.
// An Up decides the DNS listeners; any other run keeps them as they are and follows the SPOA address.
func (l *listeners) run() {
	l.mu.Lock()
	serving, dns := l.serving, l.serving && l.up
	l.up = false
	if !serving {
		l.release()
	}
	l.mu.Unlock()
	in, err := l.read()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if err != nil {
		// what is held stays as it is: the next reconcile that reads its inputs decides
		l.err = err.Error()
		l.logf("the listeners could not be read: %v", err)
		return
	}
	l.err = ""
	var plan *dnslisten.Plan
	var unmoved error // why the Resolver keeps its port: every DNS listener is refused with it
	if dns {
		plan, _ = dnslisten.PlanOf(dnslisten.Inputs{PfbDNS: in.PfbDNS, On: in.On, Enabled: in.Enabled}, &in.Facts) // Core logs the warnings: it derives the same plan
		if plan != nil {
			// recorded before Unbound is touched; the move again at each Up, as pfSense may have started Unbound since
			l.stageHook()
			if l.lock == nil {
				l.take(takeover{})
			}
			l.tookOver = true
			// plain DNS is bound while Unbound still holds the port, so a query always finds a socket; what the kernel refuses
			// while Unbound holds it is bound once Unbound is out of the way, below
			for _, w := range l.wants(plan, "") {
				if key := w.kind + " " + w.addr; (w.kind == "udp" || w.kind == "tcp") && l.held[key] == nil {
					if f, err := w.bind(); err == nil {
						l.held[key] = f
					}
				}
			}
			if plan.Standalone {
				l.take(takeover{}) // what Unbound mode recorded goes with it
				l.moved = takeover{}
				_ = l.unbound("stop", false)
			} else {
				// recorded before the move: its regeneration is the hook's
				t := takeoverOf(in, plan)
				l.take(t)
				if err := l.unbound("move", !reflect.DeepEqual(t, l.moved)); err != nil {
					unmoved = err
					l.release()
				} else {
					l.moved = t
				}
			}
		} else {
			l.release()
		}
	}
	wants := l.wants(plan, in.SPOA)
	refused := map[string]string{}
	for key, reason := range l.refused {
		if !dns && !isSPOA(key) {
			refused[key] = reason
		}
	}
	for key, f := range l.held {
		if (dns || isSPOA(key)) && !slices.ContainsFunc(wants, func(w want) bool { return w.kind+" "+w.addr == key }) {
			l.drop(key, f)
		}
	}
	for _, w := range wants {
		key := w.kind + " " + w.addr
		if _, ok := l.held[key]; ok {
			continue
		}
		var f *os.File
		err := unmoved
		if err == nil || isSPOA(key) {
			f, err = w.bind()
		}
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
}

func isSPOA(key string) bool { return strings.HasPrefix(key, "spoa ") }

// release closes the DNS listeners and gives Unbound back; a start that fails is tried again at the next run. The Resolver hook stays
// staged: with no lock held on the record it moves nothing, and pfSense lints it before it require_once's it.
func (l *listeners) release() {
	for key, f := range l.held {
		if !isSPOA(key) {
			l.drop(key, f)
		}
	}
	for key := range l.refused {
		if !isSPOA(key) {
			delete(l.refused, key)
		}
	}
	if !l.tookOver {
		return
	}
	l.take(takeover{}) // the hook moves nothing while Unbound is given back
	l.moved = takeover{}
	if err := l.unbound("start", false); err == nil {
		l.tookOver = false
		_ = os.Remove(l.taken)
		if l.lock != nil {
			_ = l.lock.Close()
			l.lock = nil
		}
	}
}

// wants are the sockets plan (nil: no DNS) and the SPOA address ask for, each with its bind.
func (l *listeners) wants(plan *dnslisten.Plan, spoa string) []want {
	var out []want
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
								if pairErr != nil {
									_ = udp.Close()
								} else if pair[1], pairErr = socketFile(udp); pairErr != nil {
									_ = pair[0].Close()
									pair[0] = nil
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
	return out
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
	b := link.Bound{Refused: maps.Clone(l.refused), Err: l.err} // the answer is written after the lock, while a release may drop refusals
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
	// wanted, bound or refused: a refused port must not read as a missing certificate
	isTLS := func(key string) bool {
		kind, _, _ := strings.Cut(key, " ")
		return kind == "dot" || kind == "doh" || kind == "doq"
	}
	if slices.ContainsFunc(keys, isTLS) || slices.ContainsFunc(slices.Collect(maps.Keys(b.Refused)), isTLS) {
		b.Cert, b.CertErr = l.cert()
		if b.CertErr != l.certWhy && b.CertErr != "" {
			l.logf("TLS certificate not handed over: %s", b.CertErr)
		}
		l.certWhy = b.CertErr
	}
	return b, files
}

// maxPEM bounds the certificate file: a chain of a few certificates and a key are a few KiB.
const maxPEM = 64 << 10

// cert is the certificate file's content, read now, or why there is none.
func (l *listeners) cert() ([]byte, string) {
	if l.pem == "" {
		return nil, "the Outpost was given no certificate file"
	}
	f, err := os.Open(l.pem)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, fmt.Sprintf("%s: cannot read: %v", l.pem, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxPEM+1))
	switch {
	case err != nil:
		return nil, fmt.Sprintf("%s: cannot read: %v", l.pem, err)
	case len(raw) > maxPEM:
		return nil, fmt.Sprintf("%s: larger than %d bytes", l.pem, maxPEM)
	}
	return raw, ""
}

// dup is a copy of f that is close-on-exec from creation, so no program started meanwhile inherits it.
func dup(f *os.File) (*os.File, error) {
	fd, err := link.FD(f)
	if err == nil {
		fd, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}

// stop closes what the Outpost holds and gives Unbound back: the Outpost stops.
func (l *listeners) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	l.release()
	for key, f := range l.held {
		l.drop(key, f)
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
