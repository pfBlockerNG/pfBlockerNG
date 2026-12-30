package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/unboundacl"
)

// listeners binds every pfB-DNS and SPOA listener (#4303) from config.xml and the live interface addresses, read through its own
// settings job ({"op":"listeners"}), never from a request, and hands them to Core. It keeps a copy of each socket it bound: a
// reconcile binds only what it lacks and closes what is no longer wanted, so unchanged listeners keep their sockets. One
// reconcile runs at a time; every request that comes meanwhile waits for one shared run after it, so a burst costs at most two.
//
// DNS listeners exist only while Core's gateway serves (ListenersUp until ListenersDown), and only an Up decides
// them. A Core that exits while it serves leaves them open for the next one (kept, #4986): queries wait on them, and only a
// ListenersDown, or settings that ask for no DNS listener, closes them. The gateway restarts for a change it serves, and its Up comes
// after. At that Up, once it bound plain DNS, the Outpost stops Unbound (Standalone) or has it run on loopback (Unbound mode, at
// runtime: config.xml keeps it on its port). A Resolver that cannot be moved keeps its port: the DNS listeners are refused with the reason. Once Core no longer serves, the Outpost asks for Unbound's
// return, which needs no settings: the settings job gives it port 53 back once pfB-DNS is off, and until then keeps it aside (#4672), so
// that no client gets an unfiltered answer; the Outpost then still has Unbound, and asks again at every reconcile. What moves Unbound is
// the package's Resolver hook (pfb_core_include.inc), at every regeneration from boot on; pfSense runs it once per PHP process, so the
// Outpost has a later regeneration of the same process made again (recheck).
//
// An answer that holds or refuses a DoT, DoH or DoQ socket carries pfB-DNS's certificate file as it is then, read as root: Core never reads
// the root-only key, and a renewal written to the file reaches Core with its next request.
type listeners struct {
	settings func(req []byte) ([]byte, error) // runs the settings job: one JSON request, its JSON reply
	logf     func(string, ...any)
	pem      string // pfB-DNS's certificate file (the chain, then the key); "": none was given
	taken    string // a file that exists while the Outpost has Unbound stopped or moved, so that its successor gives it back
	conf     string // the Resolver's unbound.conf (follow); "": not followed

	retryWait time.Duration // how long a failed start waits for its retry; set before use

	mu       sync.Mutex // the state below
	certWhy  string     // the last reason the file could not be handed over, logged once
	serving  bool       // Core's gateway serves: DNS listeners are wanted
	up       bool       // an Up waits for its run, which decides the DNS listeners
	kept     bool       // Core exited while it served: its DNS sockets wait for the next Core
	gen      uint64     // counts Up and Down
	held     map[string]*os.File
	refused  map[string]string
	err      string      // the last reconcile that could not read its inputs
	tookOver bool        // Unbound is stopped or moved for pfB-DNS, and not given back
	unmoved  error       // why the last move was refused, so Unbound answers on its port; nil: it was not
	seen     os.FileInfo // conf as recheck last judged it; nil: not yet
	retry    time.Time   // when recheck asks for Unbound's return again, after a start that failed; zero: none failed
	closed   bool        // the Outpost stopped: a reconcile still running binds and stops nothing
	safe     atomic.Bool // safe mode: Core runs pfB-DNS alone, so SPOA is not bound

	runMu   sync.Mutex // running, next
	running bool
	next    chan struct{} // closed when the run that follows the one in progress ends; nil when none is asked for
}

// newListeners runs the settings program in dir, keeps its own state in runDir and hands the certificate file pem.
func newListeners(dir, runDir, pem string, logf func(string, ...any)) *listeners {
	program := filepath.Join(dir, "pfb_core_settings.sh")
	l := &listeners{logf: logf, pem: pem, held: map[string]*os.File{}, taken: filepath.Join(runDir, "unbound.taken"), retryWait: 2 * time.Second, // Unbound may be answering unfiltered
		settings: func(req []byte) ([]byte, error) { return runSettings(program, req) }}
	_, err := os.Stat(l.taken)
	l.tookOver = err == nil // a predecessor that died with Unbound stopped or moved
	return l
}

// runSettings runs the settings program as a settings job of the Outpost's own, queued with Core's and never signalled.
func runSettings(program string, req []byte) ([]byte, error) {
	after, done := settingsTurn.Next()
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

// inputs are the settings job's listeners op: the pfbdns projection, pfB-DNS's and pfBlockerNG's switches, the SPOA address
// ("" while SPOA is off) and the platform's DNS data.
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

// unbound stops, moves or starts the platform's Unbound through the settings job: whether a start left it aside (held: pfB-DNS is
// still on), and why the action failed, nil when it did not.
func (l *listeners) unbound(action string) (held bool, err error) {
	req, _ := json.Marshal(map[string]any{"version": 1, "op": "unbound", "action": action})
	if held, err = l.settingsOp(req); err != nil {
		l.logf("Unbound could not be %s: %v", map[string]string{"stop": "stopped", "move": "moved", "start": "started again"}[action], err)
	}
	return held, err
}

// settingsOp runs the settings job's op req: the reply's held, and why the op failed, nil when it did not.
func (l *listeners) settingsOp(req []byte) (bool, error) {
	out, err := l.settings(req)
	var reply struct {
		Held  bool                      `json:"held"`
		Error *struct{ Message string } `json:"error"`
	}
	if err == nil && json.Unmarshal(out, &reply) == nil && reply.Error != nil {
		err = errors.New(reply.Error.Message)
	}
	return reply.Held, err
}

// takeoverLine starts the line of the Resolver hook's clause that only the hook writes: an admin may have pasted the clause's first
// line, its marker, into Custom Options (pfb_core_unbound() judges by it too).
const takeoverLine = "\n# takeover {"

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

// follow has the Outpost follow the Resolver's config: one that names the hook's clause already (the box booted with it, or a
// predecessor died) is Unbound moved aside, to be given back.
func (l *listeners) follow(conf string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.conf = conf
	if !l.tookOver {
		l.tookOver, _ = l.aside()
	}
}

// aside is whether unbound.conf holds the hook's clause, and why it could not be read.
func (l *listeners) aside() (bool, error) {
	conf, err := unboundacl.ReadConf(l.conf)
	return err == nil && bytes.Contains(conf, []byte(takeoverLine)), err
}

// recheck takes Unbound aside again when pfSense regenerated unbound.conf without the hook's clause while the Outpost has Unbound. pfSense
// require_once's the hook, so a second services_unbound_configure() in one PHP process (rc.linkup, an interface apply, pfB-DNS's VIP
// apply) generates the Resolver as config.xml has it, and Unbound binds the wildcard :53 and :853. Each regeneration is judged once: in
// Standalone the conf stays as it is while Unbound is stopped. One that cannot be read asks nothing: a move reads it too. A start that
// failed is asked again here too, whatever the conf holds.
func (l *listeners) recheck() {
	l.mu.Lock()
	again := !l.retry.IsZero() && !time.Now().Before(l.retry)
	if info, err := os.Stat(l.conf); l.tookOver && err == nil &&
		(l.seen == nil || !info.ModTime().Equal(l.seen.ModTime()) || info.Size() != l.seen.Size()) {
		l.seen = info
		if aside, err := l.aside(); err != nil {
			l.logf("the DNS Resolver's config cannot be read, so Unbound is left as it is: %v", err)
			if errors.As(err, new(*fs.PathError)) { // the open or the read itself, which may pass with the file unchanged
				l.seen = nil
			}
		} else if !aside {
			l.logf("pfSense regenerated the DNS Resolver without pfB-DNS's Resolver hook; taking it aside again")
			again = true
		}
	}
	if again {
		l.retry, l.up = time.Time{}, l.serving || l.kept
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
		l.up, l.kept = l.serving, false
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

// safeMode is crash-loop safe mode from now on: the SPOA socket goes, so that HAProxy is refused at once, and only the jobs pfB-DNS
// needs run (serveJobs).
func (l *listeners) safeMode() {
	l.safe.Store(true)
	l.reconcile()
}

// inSafeMode takes no lock: a job is judged by it while Unbound is being moved.
func (l *listeners) inSafeMode() bool { return l.safe.Load() }

// coreGone is Core's exit: its gateway serves no more. The DNS sockets it served stay open for the next Core.
func (l *listeners) coreGone() {
	l.mu.Lock()
	for key := range l.held {
		l.kept = l.kept || l.serving && !isSPOA(key)
	}
	release := !l.kept && (l.serving || l.tookOver)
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

// run is one reconcile. With Core's gateway stopped, the DNS listeners go and Unbound's return is asked first: that needs no settings.
// An Up decides the DNS listeners; any other run keeps them as they are and follows the SPOA address. Sockets kept for the next Core go
// once the settings ask for none.
func (l *listeners) run() {
	l.mu.Lock()
	dns := l.up
	l.up = false
	if !l.serving && !l.kept {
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
		if why := err.Error(); why != l.err { // once while it repeats: Core asks again until it has its SPOA listener (#4391)
			l.logf("the listeners could not be read: %v", err)
			l.err = why
		}
		return
	}
	l.err = ""
	var plan *dnslisten.Plan
	if dns || l.kept {
		plan, _ = dnslisten.PlanOf(dnslisten.Inputs{PfbDNS: in.PfbDNS, On: in.On, Enabled: in.Enabled}, &in.Facts) // Core logs the warnings: it derives the same plan
		if plan == nil {
			l.release()
		} else if !dns {
			plan = nil // the kept sockets stay as they are
		} else {
			// recorded before Unbound is touched; asked again at each Up, as pfSense may have started Unbound since
			l.tookOver = true
			if err := os.WriteFile(l.taken, nil, 0o644); err != nil {
				l.logf("cannot record that Unbound is taken over: %v", err)
			}
			// plain DNS is bound while Unbound still holds the port, so a query always finds a socket; what the kernel refuses
			// while Unbound holds it is bound once Unbound is out of the way, below. After a refused move Unbound answers: a socket beside
			// it would take queries from it.
			for _, w := range l.wants(plan, "") {
				if key := w.Key(); l.unmoved == nil && (w.Kind == "udp" || w.Kind == "tcp") && l.held[key] == nil {
					if f, err := w.Open(); err == nil {
						l.held[key] = f
					}
				}
			}
			l.unmoved, l.retry = nil, time.Time{}
			if plan.Standalone {
				_, _ = l.unbound("stop")
			} else if _, l.unmoved = l.unbound("move"); l.unmoved != nil {
				l.release() // every DNS listener is refused with the reason, below
			}
		}
	}
	if l.safe.Load() {
		in.SPOA = ""
	}
	wants := l.wants(plan, in.SPOA)
	refused := map[string]string{}
	for key, reason := range l.refused {
		if !dns && !isSPOA(key) {
			refused[key] = reason
		}
	}
	for key, f := range l.held {
		if (dns || isSPOA(key)) && !slices.ContainsFunc(wants, func(w dnslisten.Bind) bool { return w.Key() == key }) {
			l.drop(key, f)
		}
	}
	for _, w := range wants {
		key := w.Key()
		if _, ok := l.held[key]; ok {
			continue
		}
		var f *os.File
		err := l.unmoved
		if err == nil || isSPOA(key) {
			f, err = w.Open()
		}
		if err != nil {
			if w.Kind == "udp" || w.Kind == "tcp" {
				key = "udp+tcp " + w.Addr
			}
			if _, logged := refused[key]; !logged {
				reason := dnslisten.Reason(err)
				if !isSPOA(key) || l.refused[key] != reason { // as above
					l.logf("%v", err)
				}
				refused[key] = reason
			}
			continue
		}
		l.held[key] = f
	}
	l.refused = refused
}

func isSPOA(key string) bool { return strings.HasPrefix(key, "spoa ") }

// release closes the DNS listeners and asks for Unbound's return; a start that fails, or that keeps Unbound aside while pfB-DNS is on,
// is asked again at the next run.
func (l *listeners) release() {
	l.kept = false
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
		if aside, _ := l.aside(); !aside { // aside: the hook moved it after a refused move gave it back
			return
		}
	}
	held, err := l.unbound("start")
	l.tookOver = held || err != nil
	l.retry = time.Time{}
	if err != nil {
		l.retry = time.Now().Add(l.retryWait)
	}
	if !l.tookOver {
		_ = os.Remove(l.taken)
	}
}

// wants are the sockets plan (nil: no DNS) and the SPOA address ask for, each with its bind.
func (l *listeners) wants(plan *dnslisten.Plan, spoa string) []dnslisten.Bind {
	var out []dnslisten.Bind
	if plan != nil {
		out = plan.Binds(l.logf)
	}
	if spoa != "" {
		if ap, err := netip.ParseAddrPort(spoa); err == nil {
			spoa = ap.String() // a port with leading zeros is the same address (#4804)
		}
		out = append(out, dnslisten.Bind{Kind: "spoa", Addr: spoa, Open: func() (*os.File, error) { return l.bindSPOA(spoa) }})
	}
	return out
}

// bindSPOA binds the SPOA address, a loopback TCP address: pfSense's HAProxy runs in a chroot, out of reach of a Unix socket (#4776).
func (l *listeners) bindSPOA(spec string) (*os.File, error) {
	ap, err := netip.ParseAddrPort(spec)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, fmt.Errorf("SPOA: %q is no loopback address and port", spec)
	}
	ln, err := dnslisten.ListenTCP(ap.Addr().String(), int(ap.Port()))
	if err != nil {
		return nil, fmt.Errorf("SPOA: %w", err)
	}
	return dnslisten.SocketFile(ln)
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
		f, err := link.Dup(l.held[key])
		if err != nil {
			if isSPOA(key) { // neither handed over nor refused would tell Core that SPOA is off; Core logs it, once
				b.Refused[key] = dnslisten.Reason(err)
				continue
			}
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

// cert is the certificate file's content, read now, or why there is none.
func (l *listeners) cert() ([]byte, string) {
	if l.pem == "" {
		return nil, "the Outpost was given no certificate file"
	}
	return dnslisten.ReadPEM(l.pem)
}

// stop closes what the Outpost holds and asks for Unbound's return: the Outpost stops.
func (l *listeners) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	l.release()
	for key, f := range l.held {
		l.drop(key, f)
	}
}

// drop closes the Outpost's copy of the socket key and forgets it.
func (l *listeners) drop(key string, f *os.File) {
	_ = f.Close()
	delete(l.held, key)
}
