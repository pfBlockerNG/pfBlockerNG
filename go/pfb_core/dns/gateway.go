package dns

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Paths are pfB-DNS's files as Core is given them (its --dns-* flags): they never change while Core runs.
type Paths struct {
	StatsDir  string // the folder of the DNS statistics databases the decider counts into (Core's database folder)
	LogDir    string // where the decider writes dnsbl.log and dns_reply.log, unless RowsOnly
	MaxmindDB string // the GeoIP country database DNS Reply Logging reads; "" = none
}

// Config is what pfB-DNS serves, as Core derives it from its settings and the platform's data (pfb_dns_config.go in Core);
// a nil *Config is pfB-DNS off. Every field but Forward, which is swapped in place, restarts the gateway when it changes.
type Config struct {
	Listen, Listen53                     []string // plain DNS addresses: on Port, and on 53
	Port                                 int
	DoTListen, DoTListen853              []string
	DoHListen, DoHListen443              []string
	DoQListen, DoQListen853              []string
	DoTPort, DoHPort, DoQPort            int
	DoTPort6, DoHPort6, DoQPort6         int // 0 inherits the IPv4 port
	DoHTrusted                           []string
	DNSName                              string
	DDR                                  bool
	DDRDoH443, NameAnswers, ListenerInfo []string // ADDR; LOCAL=ADDR[,ADDR]; IP=BASE64UTF8 (each listener's interface)
	NoModule, ReplyLog                   bool     // DNSBL off; with it, log the replies relayed
	Unbound                              string   // Unbound's PROXYv2 HOST:PORT; "" is Standalone
	Limits                               Limits   // the zero value is every default
	Forward                              forward.Config
}

// Limits are the concurrency limits an administrator may set (#5728); a zero field is its default (query.go).
type Limits struct {
	UDPQueries, TCPQueries, MuxQueries int           // in flight at once: UDP; TCP and DoT together; DoH and DoQ together
	TCPConns, DoHConns, DoQConns       int           // open at once: TCP and DoT together; DoH; DoQ
	ConnQueries                        int           // in flight on one TCP or DoT connection; the streams of a DoH or DoQ one
	Idle                               time.Duration // how long an idle connection is kept, and a client may take to take a reply
}

func (l Limits) orDefaults() Limits {
	return Limits{UDPQueries: cmp.Or(l.UDPQueries, maxUDPInflight), TCPQueries: cmp.Or(l.TCPQueries, maxTCPInflight),
		MuxQueries: cmp.Or(l.MuxQueries, maxMuxInflight), TCPConns: cmp.Or(l.TCPConns, maxTCPConns), DoHConns: cmp.Or(l.DoHConns, maxDoHConns),
		DoQConns: cmp.Or(l.DoQConns, maxDoQConns), ConnQueries: cmp.Or(l.ConnQueries, maxConnQueries), Idle: cmp.Or(l.Idle, defaultTCPIdle)}
}

// sameListeners is whether a and b serve the same listeners, decider and limits: only their forwarding may differ.
func sameListeners(a, b *Config) bool {
	x, y := *a, *b
	x.Forward, y.Forward = forward.Config{}, forward.Config{}
	return reflect.DeepEqual(x, y)
}

// Binder hands pfB-DNS the sockets it serves (#4303): on pfSense the Outpost, which binds them as root from config.xml and the
// interfaces' addresses, never from what Core asks; on a platform without an Outpost Core's own (#4740). Up says the gateway may
// serve now (in Standalone its decider booted) and returns what it handed. Asked again while nothing changed, it hands the same
// sockets, and the certificate as it is then. Down says the gateway serves no more: its sockets close. The Outpost also has Unbound
// leave the port at Up and gives it back at Down; Core's own binder touches no Unbound.
type Binder interface {
	Up(ctx context.Context) (Handed, error)
	Down(ctx context.Context)
}

// Handed is a Binder's answer: every DNS socket bound, as files of their own (kinds udp and tcp: plain DNS; dot, doh, doq), the
// refusals by "<kind> <addr>" (plain DNS as "udp+tcp"), and with a TLS socket among them the certificate DoT, DoH and DoQ serve
// (the chain, then the key, as PEM; the Binder reads it, so that on pfSense Core never reads the root-only key), or why there is
// none.
type Handed struct {
	Sockets []Socket
	Refused map[string]string
	Cert    []byte
	CertErr string
}

// Socket is one socket a Binder bound, on Addr (HOST:PORT).
type Socket struct {
	Kind, Addr string
	File       *os.File
}

// Pinholes opens the addresses in a reply to client (#5744). The reply is sent once the channel it returns is closed, which the callee
// does within a bound of its own; nil: at once.
type Pinholes func(client netip.Addr, reply []byte) (opened <-chan struct{})

// Gateway is pfB-DNS in Core's process (#4303): Apply hands it the Config to serve, and one goroutine of its own makes it so,
// latest first: a newer Config ends a boot still running (it never waits for one), and nothing waits on a decider's Close for
// longer than closeBudget. A start that fails is tried again after retryDelay while it is still the Config asked for.
type Gateway struct {
	paths  Paths
	source func() decider.Options // what a boot loads: the snapshot file, Core's settings and unlocks, read when the boot begins
	// settings is the dns and policy/dnsbl projections Core holds now: what DNSBL Control commands are judged by while none serves
	settings func() (dns, policy map[string]any)
	booted   func(decider.Options) // told, once a boot serves, what it booted from
	binder   Binder
	notify   func(text string) // the user's notices (a forwarding fallback); nil: logged only
	logf     func(format string, args ...any)
	seams    seams // a test's
	timer    func(d time.Duration) (<-chan time.Time, func() bool)

	mu     sync.Mutex
	want   *Config
	gen    uint64             // counts Apply and Stop: a boot whose gen is not the latest is stale
	asked  uint64             // the latest reconfigure generation Core asked for (ApplyGeneration)
	cancel context.CancelFunc // ends the boot running; nil when none runs
	srv    *server
	served *Config // what srv serves
	local  *local.Table
	quit   bool
	holes  Pinholes // what opens the addresses of every reply (SetPinholes)
	acl    ACL      // who every server answers: the platform's ACL (SetACL)

	applied uint64  // the latest reconfigure generation whose step ended: the status reports it (#4303)
	outcome Outcome // what the latest step for a generation came to (#4459)

	overlay sync.Mutex              // the decider's overlay calls, and the worker's stop of the server that holds the decider
	held    decider.Held            // what DNSBL Control commands set (#4584): every server's decider takes it before its first query
	control atomic.Pointer[overlay] // the decider commands and settings go to, from before it answers its first query until its stop; under overlay, but for Served
	given   [2]map[string]any       // the dns and policy/dnsbl projections control last took; none after one it refused; under overlay
	kick    chan struct{}
	done    chan struct{}
}

const (
	defaultRetryDelay  = 30 * time.Second // a start that failed (no address bound, the decider did not boot) is tried again
	defaultCloseBudget = 5 * time.Second  // the old decider's Close, on top of shutdown's own budget, before the next boot
)

// NewGateway is a Gateway over paths that serves nothing until Apply; its goroutine runs until Stop.
func NewGateway(paths Paths, source func() decider.Options, settings func() (dns, policy map[string]any), booted func(decider.Options), binder Binder, notify func(string),
	logf func(format string, args ...any)) *Gateway {
	return newGatewayWith(paths, source, settings, booted, binder, notify, logf, seams{})
}

func newGatewayWith(paths Paths, source func() decider.Options, settings func() (dns, policy map[string]any), booted func(decider.Options), binder Binder, notify func(string),
	logf func(format string, args ...any), s seams) *Gateway {
	g := &Gateway{paths: paths, source: source, settings: settings, booted: booted, binder: binder, notify: notify, logf: logf, seams: s,
		timer: s.bootTimer, kick: make(chan struct{}, 1), done: make(chan struct{})}
	if g.timer == nil {
		g.timer = wallTimer
	}
	g.outcome.State = "stopped"
	go g.run()
	return g
}

// Apply asks for c (nil: off) in place of whatever was asked before, and returns at once: a boot still running for an
// earlier Config is ended. The Config asked for already restarts only when the Binder now hands other sockets (an address its
// start could not bind that it can now).
func (g *Gateway) Apply(c *Config) { g.ApplyGeneration(c, 0) }

// ApplyGeneration is Apply for Core's reconfigure generation gen: the status reports gen applied once a step for c has ended (it
// serves c, found c served and the Binder's sockets unchanged, or stopped for a nil c). A step that gave way to a newer Apply,
// and a start that failed, apply nothing: the newer step, or the retry that serves, does.
func (g *Gateway) ApplyGeneration(c *Config, gen uint64) {
	g.mu.Lock()
	if g.quit {
		g.mu.Unlock()
		return
	}
	same := reflect.DeepEqual(c, g.want)
	if gen > g.asked || !same {
		g.outcome.Error = "" // what is asked for now has not failed; only a retry keeps a failed start's error (#4707)
	}
	g.asked = max(g.asked, gen)
	if same {
		g.mu.Unlock()
		g.wake()
		return
	}
	g.want = c
	g.gen++
	if g.cancel != nil {
		g.cancel()
	}
	g.mu.Unlock()
	g.wake()
}

func (g *Gateway) wake() {
	select {
	case g.kick <- struct{}{}:
	default:
	}
}

// Stop ends any boot, stops serving (its drain and the decider's Close, each within its budget) and the goroutine, and returns
// once that is done; a Standalone gateway gives Unbound back first.
func (g *Gateway) Stop() {
	g.mu.Lock()
	g.want, g.quit = nil, true
	g.gen++
	if g.cancel != nil {
		g.cancel()
	}
	g.mu.Unlock()
	g.wake()
	<-g.done
}

// Serving is whether a gateway serves now.
func (g *Gateway) Serving() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.srv != nil
}

// Off is whether the gateway is asked to serve nothing.
func (g *Gateway) Off() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.want == nil
}

// run is the Gateway's goroutine: each wake-up makes the latest Config so.
func (g *Gateway) run() {
	defer close(g.done)
	var retry <-chan time.Time
	stopRetry := func() bool { return false }
	for {
		select {
		case <-g.kick:
		case <-retry:
		}
		stopRetry()
		retry = nil
		g.mu.Lock()
		want, gen, quit, asked := g.want, g.gen, g.quit, g.asked
		g.mu.Unlock()
		err := g.step(want, gen)
		g.mu.Lock()
		if g.gen == gen { // a step that gave way to a newer Apply served nothing: the newer one's step applies
			switch {
			case err != nil && g.srv != nil: // a rebound check the Binder did not answer: it serves on, and the retry applies
			case err != nil:
				g.outcome = Outcome{State: "failed", Generation: asked, Error: err.Error()}
			case g.srv != nil:
				g.applied, g.outcome = asked, Outcome{State: "serving", Generation: asked}
			default:
				g.applied, g.outcome = asked, Outcome{State: "stopped", Generation: asked}
			}
		}
		g.mu.Unlock()
		if err != nil {
			delay := g.seams.retryDelay
			if delay == 0 {
				delay = defaultRetryDelay
			}
			retry, stopRetry = g.timer(delay)
		}
		if quit {
			return
		}
	}
}

// step makes want so, for generation gen; an error is a start that failed, or a rebound check the Binder did not answer, and is
// to be tried again.
func (g *Gateway) step(want *Config, gen uint64) error {
	g.mu.Lock()
	cur, served := g.srv, g.served
	g.mu.Unlock()
	if cur != nil && want != nil && sameListeners(served, want) {
		if other, err := g.rebound(cur); !other {
			if !reflect.DeepEqual(served.Forward, want.Forward) {
				cur.g.installRouter(&want.Forward, g.notify)
			}
			g.mu.Lock()
			g.served = want
			g.mu.Unlock()
			return err
		}
	}
	if cur != nil {
		g.overlay.Lock()
		g.mu.Lock()
		g.srv, g.served = nil, nil
		g.outcome.State = "stopped" // the server withdrawn is no more what the outcome reports serving (#4459); its generation stays
		if want != nil {
			g.outcome.State = "starting"
		}
		g.mu.Unlock()
		g.control.Store(nil)
		cur.shutdown()
		g.overlay.Unlock()
		g.awaitClose(cur)
		g.release() // a next Standalone start takes Unbound's port over again once its decider booted
	}
	if want == nil {
		if cur != nil {
			g.logf("stopped: pfB-DNS serves nothing")
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.mu.Lock()
	if g.gen != gen { // a newer Apply came meanwhile: its own wake-up serves it
		g.mu.Unlock()
		return nil
	}
	g.cancel = cancel
	g.outcome.State = "starting" // its generation stays the last one a step ended for
	if g.asked != g.outcome.Generation {
		g.outcome.Error = "" // a start that failed after newer settings were asked for is not theirs (#4707)
	}
	g.mu.Unlock()
	opts := g.source()
	srv, err := start(g.config(want, opts, ctx.Done()), g.logf)
	g.mu.Lock()
	g.cancel = nil
	stale := g.gen != gen
	if err == nil && !stale {
		g.srv, g.served = srv, want
		if g.local != nil {
			srv.g.records.Store(g.local)
		}
	}
	g.mu.Unlock()
	if err != nil {
		if !errors.Is(err, errInterrupted) {
			g.logf("pfb_dns_gateway: %v", err)
		}
		g.release() // the Binder may have bound, and stopped Unbound, before the start failed
		if stale || errors.Is(err, errInterrupted) {
			return nil
		}
		return err
	}
	if stale {
		g.overlay.Lock()
		g.control.Store(nil)
		srv.shutdown()
		g.overlay.Unlock()
		g.awaitClose(srv)
		g.release()
		return nil
	}
	if g.booted != nil {
		g.booted(opts)
	}
	return nil
}

// rebound is whether the Binder now hands other sockets than srv's start was handed: one it could not bind then (#3598: an IPv6
// address in DAD, an interface without its address yet) can be now, or one is gone. A restart serves them. Asking also has the
// Binder redo its own part (in Standalone, stopping an Unbound the platform started again), and a certificate it hands that
// differs from the last is served from the next handshake on, with no restart. An error is a check the Binder did not answer.
func (g *Gateway) rebound(srv *server) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), binderTimeout)
	defer cancel()
	h, err := g.binder.Up(ctx)
	if err != nil {
		g.logf("the listeners cannot be had: %v; the gateway keeps those it serves and asks again", err)
		return false, err
	}
	handed := map[string]bool{}
	for _, sock := range h.Sockets {
		handed[sock.Kind+" "+sock.Addr] = true
		_ = sock.File.Close()
	}
	if maps.Equal(handed, srv.handed) {
		srv.certs.renew(h.Cert)
		return false, nil
	}
	var gained, lost []string
	for key := range handed {
		if !srv.handed[key] {
			gained = append(gained, key)
		}
	}
	for key := range srv.handed {
		if !handed[key] {
			lost = append(lost, key)
		}
	}
	slices.Sort(gained)
	slices.Sort(lost)
	g.logf("the listeners changed (new %v, gone %v): restarting the gateway", gained, lost)
	return true, nil
}

// awaitClose waits for srv's decider to close, at most closeBudget: one decider in the process at a time, unless its Close hangs.
func (g *Gateway) awaitClose(srv *server) {
	budget := g.seams.closeBudget
	if budget == 0 {
		budget = defaultCloseBudget
	}
	expired, stop := g.timer(budget)
	defer stop()
	select {
	case <-srv.closed:
	case <-expired:
		g.logf("the previous decider did not close within %s: booting the next one beside it", budget)
	}
}

// release tells the Binder the gateway serves no more.
func (g *Gateway) release() {
	ctx, cancel := context.WithTimeout(context.Background(), binderTimeout)
	defer cancel()
	g.binder.Down(ctx)
}

// config is the gateway's internal config for c, with the decider's source opts and the boot's interrupt.
func (g *Gateway) config(c *Config, opts decider.Options, interrupt <-chan struct{}) config {
	cfg := config{timeout: upstreamTimeout}
	cfg.listen, cfg.listen53, cfg.port = c.Listen, c.Listen53, c.Port
	cfg.dotListen, cfg.dotListen853, cfg.dotPort, cfg.dotPort6 = c.DoTListen, c.DoTListen853, c.DoTPort, c.DoTPort6
	cfg.dohListen, cfg.dohListen443, cfg.dohPort, cfg.dohPort6, cfg.dohTrusted = c.DoHListen, c.DoHListen443, c.DoHPort, c.DoHPort6, c.DoHTrusted
	cfg.doqListen, cfg.doqListen853, cfg.doqPort, cfg.doqPort6 = c.DoQListen, c.DoQListen853, c.DoQPort, c.DoQPort6
	cfg.dnsName, cfg.ddr, cfg.ddrDoH443, cfg.nameAnswers, cfg.listenerInterfaces = c.DNSName, c.DDR, c.DDRDoH443, c.NameAnswers, c.ListenerInfo
	cfg.noModule, cfg.replyLog, cfg.limits = c.NoModule, c.ReplyLog, c.Limits
	cfg.upstream, cfg.standalone = c.Unbound, c.Unbound == ""
	cfg.acl, cfg.statsDir, cfg.logDir, cfg.maxmindDB = &g.acl, g.paths.StatsDir, g.paths.LogDir, g.paths.MaxmindDB
	g.mu.Lock()
	cfg.pinholes = g.holes
	g.mu.Unlock()
	cfg.source, cfg.interrupt, cfg.seams = opts, interrupt, g.seams
	fwd := c.Forward
	cfg.forward, cfg.notify, cfg.binder, cfg.ready = &fwd, g.notify, g.binder, g.hold
	return cfg
}

// overlay is what the real decider takes from Core while it serves (decider.Frontend).
type overlay interface {
	Reload(unlocks []dnsbl.Unlock) error
	SetSettings(dns, policy map[string]any) error
	SetUnlocks(unlocks []dnsbl.Unlock)
	Control(command ...string) (applied bool, message string, err error)
	Hold(h *decider.Held, dns, policy map[string]any) error
	DNSBL() *decider.DNSBLStatus
	Bypass() decider.Bypass
}

// decider is the serving decider that takes Core's changes; nil when the gateway does not serve or booted no module. The caller
// holds overlay, so that the server is not stopped under it.
func (g *Gateway) decider() overlay {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.srv == nil {
		return nil
	}
	o, _ := g.srv.frontend.(overlay)
	return o
}

// Reload loads the snapshot file again, with unlocks, the temporary unlocks and locks Core holds now: Core's Update is done. A
// snapshot that does not load keeps the base served, with unlocks; the decider logs which. Not serving: nothing (the next boot
// reads it).
func (g *Gateway) Reload(unlocks []dnsbl.Unlock) bool {
	g.overlay.Lock()
	defer g.overlay.Unlock()
	if d := g.decider(); d != nil {
		_ = d.Reload(unlocks)
		return true
	}
	return false
}

// hold gives fe, booted and not answering yet, the DNSBL Control state, and has the commands and settings from here on go to it. The
// settings are read again: what is held may rest on newer ones than the boot began with.
func (g *Gateway) hold(fe frontend) {
	g.overlay.Lock()
	defer g.overlay.Unlock()
	if d, ok := fe.(overlay); ok {
		dns, policy := g.settings()
		g.given = [2]map[string]any{dns, policy}
		g.control.Store(&d)
		if d.Hold(&g.held, dns, policy) != nil {
			g.given = [2]map[string]any{}
		}
	}
}

// SetSettings serves Core's dns and policy/dnsbl projections now; false when nothing serves them: what they change of the DNSBL
// Control state held is changed all the same.
func (g *Gateway) SetSettings(dns, policy map[string]any) (bool, error) {
	g.overlay.Lock()
	defer g.overlay.Unlock()
	if control := g.control.Load(); control != nil {
		given := [2]map[string]any{dns, policy}
		if reflect.DeepEqual(given, g.given) { // taking them again would empty the decision cache for nothing
			return true, nil
		}
		err := (*control).SetSettings(dns, policy)
		if g.given = given; err != nil {
			g.given = [2]map[string]any{}
		}
		return true, err
	}
	return false, g.held.SetSettings(dns, policy)
}

// SetUnlocks serves the temporary unlocks and locks Core holds now, the whole set; false when nothing serves them.
func (g *Gateway) SetUnlocks(unlocks []dnsbl.Unlock) bool {
	g.overlay.Lock()
	defer g.overlay.Unlock()
	if d := g.decider(); d != nil {
		d.SetUnlocks(unlocks)
		return true
	}
	return false
}

// SetACL serves s as the ACL (#4448): to the gateway serving now, from its next lookup, and to every later one (ACL.Set).
func (g *Gateway) SetACL(s platform.ACLs) { g.acl.Set(s) }

// SetPinholes has p open the addresses of every reply (#5744), of each server that starts from now on.
func (g *Gateway) SetPinholes(p Pinholes) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.holes = p
}

// Bypass is who pfB-DNS bypasses now, or from its first reply on (#5744); false when nothing serves: it is then only the bypass list that the next server gets.
func (g *Gateway) Bypass() (decider.Bypass, bool) {
	g.overlay.Lock()
	defer g.overlay.Unlock()
	if control := g.control.Load(); control != nil { // it has the timers of what is held: looking there would end a bypass without it
		return (*control).Bypass(), true
	}
	list, _ := g.held.Bypassed(g.settings()) // no settings, no list
	return decider.Bypass{List: list}, false
}

// Served is Bypass while pfB-DNS serves, else nothing. It waits for no reload, which holds overlay: the replies ask it.
func (g *Gateway) Served() (b decider.Bypass) {
	if control := g.control.Load(); control != nil {
		b = (*control).Bypass()
	}
	return b
}

// Failed is whether the last start failed, also while it is tried again.
func (g *Gateway) Failed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcome.Error != ""
}

// SetLocal serves t as the local records (#4298): the gateway serving now and every later one; nil serves none.
func (g *Gateway) SetLocal(t *local.Table) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.local = t
	if g.srv != nil {
		g.srv.g.records.Store(t)
	}
}

// UpstreamState is the forwarder's upstreams (#4410), and whether pfB-DNS serves; a zero State when it forwards nothing itself.
func (g *Gateway) UpstreamState() (forward.State, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.srv == nil {
		return forward.State{}, false
	}
	if r := g.srv.g.router.Load(); r != nil {
		return r.State(), true
	}
	return forward.State{}, true
}

// ClearCache empties the forwarder's reply cache; false when no gateway serves.
func (g *Gateway) ClearCache() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.srv == nil {
		return false
	}
	if r := g.srv.g.router.Load(); r != nil {
		r.ClearCache()
	}
	return true
}

// Outcome is pfB-DNS's state (#4459): starting, serving, stopped, or failed with Error, which stays while that start is retried, until
// one serves or other settings are asked for (#4707). Generation is the latest reconfigure generation a step ended for (Core's, as
// asked when the step began): a start in progress keeps the one before.
type Outcome struct {
	State      string `json:"state"`
	Generation uint64 `json:"generation"`
	Error      string `json:"error,omitempty"`
}

// Status is pfB-DNS's state as GetDNSStatus reports it: the generation applied, the latest outcome, the applied status and what
// the decider loaded. Status is nil while nothing serves; DNSBL is nil while the decider runs without the module.
type Status struct {
	Generation uint64               `json:"generation"`
	Outcome    Outcome              `json:"outcome"`
	Status     *AppliedStatus       `json:"status"`
	DNSBL      *decider.DNSBLStatus `json:"dnsbl"`
}

// Status is pfB-DNS's state now.
func (g *Gateway) Status() (Status, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := Status{Generation: g.applied, Outcome: g.outcome}
	if g.srv == nil {
		return st, nil
	}
	applied, err := g.srv.view.status()
	if err != nil {
		return Status{}, err
	}
	st.Status = applied
	if d, ok := g.srv.frontend.(overlay); ok {
		st.DNSBL = d.DNSBL()
	}
	return st, nil
}

// Control runs one DNSBL Control command (decider.Frontend.Control) and reports whether it is live: applied to the serving decider
// once it returns. Otherwise it is judged by the settings Core holds, and held for the next one.
func (g *Gateway) Control(command ...string) (applied, live bool, message string, err error) {
	g.overlay.Lock()
	defer g.overlay.Unlock()
	if control := g.control.Load(); control != nil {
		applied, message, err = (*control).Control(command...)
		return applied, true, message, err
	}
	dns, policy := g.settings()
	applied, message, err = g.held.Control(dns, policy, command...)
	return applied, false, message, err
}
