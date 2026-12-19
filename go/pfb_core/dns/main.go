// Package dns is pfB-DNS, the DNS network layer (issue #3513), which Core hosts in its own process since #4303 (Gateway): it
// serves plain DNS over UDP and TCP, and DoT, DoH and DoQ with the certificate pfBlockerNG writes from the pfB-DNS settings'
// selection; applies the Resolver ACL before anyone is asked, lets the DNSBL decider (package decider) decide every other
// query, and forwards to Unbound with a PROXYv2 header naming the client.
//
// docs/misc/dns-gateway-transports.md is the encrypted transports. Log lines, on Core's stderr without its prefix:
//
//	starting pid <pid>                  the first line of every start, before the decider boots
//	listening udp+tcp <host>:<port>     one per bound plain DNS address, once the decider has booted
//	listening dot|doh|doq <host>:<port> one per bound TLS listener
//	ready upstream <host>:<port> pid <pid>
//	stopped: pfB-DNS serves nothing     the gateway stopped as the settings serve no DNS (Gateway); a restart never logs it
package dns

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

const (
	defaultReadyTimeout   = 300 * time.Second // the decider boots the whole DNSBL database before the gateway serves
	defaultShutdownBudget = 4 * time.Second   // all of shutdown: the Outpost sends KILL 4 s after TERM
	upstreamTimeout       = 5 * time.Second   // the wait for Unbound per exchange
)

type config struct {
	listen             []string
	listen53           []string
	port               int
	upstream           string
	timeout            time.Duration
	acl                *ACL // who the gateway answers; nil: every client
	dotPort            int
	dotListen          []string
	dotListen853       []string
	dohListen          []string
	dohPort            int
	dohTrusted         []string
	doqListen          []string
	doqListen853       []string
	doqPort            int
	dotPort6           int // zero inherits the IPv4 port
	dohPort6           int
	doqPort6           int
	statsDir           string          // Paths.StatsDir: the folder of the DNS statistics databases the decider counts into
	logDir             string          // Paths.LogDir: where the decider writes dnsbl.log and dns_reply.log, unless RowsOnly
	maxmindDB          string          // Paths.MaxmindDB: the GeoIP country database reply logging reads; "" = none
	ready              func(frontend)  // called with the decider booted, before any listener answers a query; nil: nothing
	source             decider.Options // what Core gives the decider: the snapshot file, the settings and the unlocks
	noModule           bool            // pfB-DNS modes: decider.Options' fields of the same names
	replyLog           bool
	dnsName            string   // Config.DNSName: DDR's target and the name answered A and AAAA; "" = none
	nameAnswers        []string // Config.NameAnswers: LOCAL=ADDR[,ADDR] values, each parsed by newNameAnswers; need dnsName
	ddr                bool     // Config.DDR: answer resolver.arpa. and designate the encrypted transports (RFC 9462); needs dnsName
	ddrDoH443          []string // Config.DDRDoH443: addresses DDR advertises DoH on without a port, each parsed by doh443Set; need ddr
	dohListen443       []string // Config.DoHListen443: addresses DoH is bound on port 443
	listenerInterfaces []string
	standalone         bool   // #4298: pfB-DNS forwards itself and Unbound is stopped while it serves; upstream is then unused
	binder             Binder // hands the sockets over: before the decider boots, or in Standalone once it booted (Unbound then stops)
	forward            *forward.Config
	notify             func(text string) // what the forwarder tells the user (a fallback, and the return to Unbound)

	safeSearch *safeSearch // the SafeSearch targets' last good addresses, which the server refreshes; nil: nobody does

	interrupt <-chan struct{} // closed when Core stops: start stops waiting for the decider

	seams // a test's; a Restart keeps them
}

// seams are a test's hooks into the gateway's start and stop; the zero value is production.
type seams struct {
	trace          func(step string)                       // called after bind and when the decider has booted
	open           func(decider.Options) (frontend, error) // boots the decider; nil is the real one (openDecider)
	readyTimeout   time.Duration
	bootTimer      func(d time.Duration) (expired <-chan time.Time, stop func() bool) // the deadline of a decider's boot; nil is a time.Timer of d
	shutdownBudget time.Duration
	retryDelay     time.Duration // the Gateway's wait before it starts a failed start again; zero is defaultRetryDelay
	closeBudget    time.Duration // the Gateway's wait for the previous decider's Close; zero is defaultCloseBudget
	clock          budgetClock   // what shutdown measures its budget by; the zero value is the wall clock
	doh443Port     int           // the port DoHListen443 is bound on, which DDR advertises as 443; zero is 443. A test cannot bind 443
}

// budgetClock is the time shutdown measures its budget by: now, and a timer of a duration that reports when it ran out. A
// test replaces them, so that a budget is never a wall-clock assertion. A nil field is the wall clock.
type budgetClock struct {
	now   func() time.Time
	timer func(d time.Duration) (expired <-chan time.Time, stop func() bool)
}

// frontend is the decider the gateway asks: (*decider.Frontend) in production. Degraded is what it serves without.
type frontend interface {
	Resolve(wire []byte, clientIP string, fwd func([]byte) []byte, transport, listenerIP, listenerInterface string) []byte
	Degraded() []decider.DegradedPart
	Close()
}

// openDecider boots the real decider.
func openDecider(opts decider.Options) (frontend, error) {
	f, err := decider.Open(opts)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// server is a started gateway: listeners bound, decider booted, serving.
type server struct {
	cfg      config
	logf     func(format string, args ...any)
	g        *gateway
	frontend frontend
	served   map[string]bool // what it serves, by listenerSet key
	handed   map[string]bool // every socket its Binder handed it, served or not, as "<kind> <addr>": each half of a plain pair apart
	certs    *certStore      // what DoT, DoH and DoQ serve; nil when none of them is served
	once     sync.Once
	closed   chan struct{} // closed once the decider is closed (shutdown)
	view     *statusView   // what the applied status is read from
}

// start logs `starting pid`, takes the sockets its Binder bound (each refusal is logged and listed in the status), boots the
// decider in this process, reports readiness and begins serving. Nothing but a plain DNS service is required: a DNS name, DDR
// or DNSBL that cannot be had is served without (issue #3848) and listed in the status. On any error nothing is left running
// or bound.
func start(cfg config, logf func(format string, args ...any)) (*server, error) {
	logf("starting pid %d", os.Getpid()) // first, so that a reader of the log finds where this start begins
	trace := cfg.trace
	if trace == nil {
		trace = func(string) {}
	}
	if cfg.readyTimeout == 0 {
		cfg.readyTimeout = defaultReadyTimeout
	}
	if cfg.shutdownBudget == 0 {
		cfg.shutdownBudget = defaultShutdownBudget
	}
	acl := cfg.acl
	if acl == nil {
		acl = &ACL{}
	}
	refused := map[string]string{} // start-time bind refusals, for the status
	handed := map[string]bool{}
	var listeners []*plainListener
	var secure *tlsListeners
	var certs *certStore
	var names *nameAnswers
	var ddrAnswers *ddr
	var lost map[string]string
	closeListeners := func() {
		for _, l := range listeners {
			l.close()
		}
		secure.close()
	}
	bind := func() error {
		ctx, cancel := untilInterrupted(cfg.interrupt, binderTimeout)
		defer cancel()
		h, err := cfg.binder.Up(ctx)
		if err != nil {
			return fmt.Errorf("the listeners cannot be had: %w", err)
		}
		for key, reason := range h.Refused {
			_, addr, _ := strings.Cut(key, " ")
			logf("cannot listen on %s: %s", addr, reason)
			refused[key] = reason
		}
		var dot, doh []*net.TCPListener
		var doq []*net.UDPConn
		halves := map[netip.AddrPort]*plainListener{}
		for _, sock := range h.Sockets {
			handed[sock.Kind+" "+sock.Addr] = true
			switch sock.Kind {
			case "tcp", "dot", "doh":
				ln, err := net.FileListener(sock.File)
				tcp, ok := ln.(*net.TCPListener)
				if !ok {
					logf("the %s socket handed over is no TCP listener: %v", sock.Kind, err)
					if err == nil {
						_ = ln.Close()
					}
					break
				}
				switch sock.Kind {
				case "tcp":
					half(halves, &listeners, tcp.Addr().(*net.TCPAddr).AddrPort()).tcp = tcp
				case "dot":
					dot = append(dot, tcp)
				default:
					doh = append(doh, tcp)
				}
			case "udp", "doq":
				pc, err := net.FilePacketConn(sock.File)
				udp, ok := pc.(*net.UDPConn)
				if !ok {
					logf("the %s socket handed over is no UDP socket: %v", sock.Kind, err)
					if err == nil {
						_ = pc.Close()
					}
					break
				}
				if sock.Kind == "doq" {
					doq = append(doq, udp)
				} else {
					half(halves, &listeners, udp.LocalAddr().(*net.UDPAddr).AddrPort()).udp = udp
				}
			}
			_ = sock.File.Close()
		}
		// plain DNS serves a UDP socket and a TCP one together: a half pair is no listener
		listeners = slices.DeleteFunc(listeners, func(l *plainListener) bool {
			if l.udp == nil || l.tcp == nil {
				l.close()
				return true
			}
			return false
		})
		if len(listeners) == 0 {
			(&tlsListeners{dot: dot, doh: doh, doq: doq}).close()
			// every listener refused for one reason (the Outpost's, for a Resolver it could not move): the error says it
			reasons := slices.Compact(slices.Sorted(maps.Values(h.Refused)))
			if len(reasons) == 1 {
				return fmt.Errorf("no address could be bound: %s", reasons[0])
			}
			return errors.New("no address could be bound")
		}
		secure = newTLSListeners(cfg, dot, doh, doq, h, logf)
		if secure != nil {
			certs = secure.certs
		}
		names, ddrAnswers, lost = nameAndDDR(cfg, secure, logf)
		trace("bind")
		return nil
	}
	// A takeover (Standalone, #4298) binds once the decider booted: a query meanwhile finds no pfB-DNS that cannot filter yet
	if !cfg.standalone {
		if err := bind(); err != nil {
			return nil, err
		}
	}

	var dnsblLost string
	fe, err := bootDecider(cfg)
	if err != nil && !errors.Is(err, errInterrupted) && !cfg.noModule {
		// The DNSBL is not worth the gateway: boot again with no module, so that every query is forwarded.
		logf("%v; booting the decider again with no module: the DNSBL does not block", err)
		dnsblLost = err.Error()
		withoutModule := cfg
		withoutModule.noModule, withoutModule.replyLog = true, false
		fe, err = bootDecider(withoutModule)
	}
	if err == nil && cfg.standalone {
		if err = bind(); err != nil {
			fe.Close()
		}
	}
	if err != nil {
		closeListeners()
		return nil, err
	}
	if dnsblLost != "" {
		lost["dnsbl"] = dnsblLost
	}
	trace("ready")

	g := newGateway(acl, fe.Resolve, newUpstream(cfg.upstream, cfg.timeout), cfg.timeout, logf)
	g.ddr, g.names = ddrAnswers, names
	if cfg.forward != nil {
		g.installRouter(cfg.forward, cfg.notify)
	}
	interfaces := listenerInterfaceTable(cfg.listenerInterfaces, logf)
	g.listenerInterfaces.Store(&interfaces)
	if cfg.ready != nil {
		cfg.ready(fe)
	}
	s := &server{cfg: cfg, logf: logf, g: g, frontend: fe, handed: handed, certs: certs}
	set := newListenerSet(g, cfg)
	set.refused = refused // the binds above record into it before the set exists
	for _, l := range listeners {
		set.track("udp+tcp", l.addr(), g.serve(l))
	}
	secure.serve(set)
	s.served = map[string]bool{}
	for key := range set.served {
		s.served[key] = true
	}
	s.view = &statusView{certs: certs, listeners: set, names: names, ddr: ddrAnswers, lost: lost, frontend: fe, g: g}
	for _, l := range listeners {
		logf("listening udp+tcp %s", l.addr())
	}
	secure.report(logf)
	if d, ok := fe.(interface{ SafeSearchTargets() []string }); ok && cfg.safeSearch != nil {
		g.wg.Go(func() {
			t := time.NewTicker(safeSearchEvery)
			defer t.Stop()
			cfg.safeSearch.run(g.ctx, d.SafeSearchTargets, g.askSelf, t.C)
		})
	}
	logf("ready upstream %s pid %d", cfg.upstream, os.Getpid())
	return s, nil
}

// bootDecider boots the decider, giving up after readyTimeout (cfg.bootTimer) or when cfg.interrupt closes (errInterrupted).
// Open runs on its own goroutine so that neither waits for it; a result that arrives after the wait ended is Closed.
func bootDecider(cfg config) (frontend, error) {
	type booted struct {
		f   frontend
		err error
	}
	done := make(chan booted, 1)
	go func() {
		open := cfg.open
		if open == nil {
			open = openDecider
		}
		opts := cfg.source
		opts.StatsDir, opts.LogDir, opts.MaxmindDB = cfg.statsDir, cfg.logDir, cfg.maxmindDB
		opts.NoModule, opts.ReplyLog = cfg.noModule, cfg.replyLog
		f, err := open(opts)
		done <- booted{f, err}
	}()
	timer := cfg.bootTimer
	if timer == nil {
		timer = wallTimer
	}
	expired, stopBound := timer(cfg.readyTimeout)
	defer stopBound()
	var err error
	select {
	case b := <-done:
		if b.err != nil {
			return nil, fmt.Errorf("decider: %w", b.err)
		}
		return b.f, nil
	case <-cfg.interrupt:
		err = errInterrupted
	case <-expired:
		err = fmt.Errorf("decider did not boot within %s", cfg.readyTimeout)
	}
	go func() {
		if b := <-done; b.f != nil {
			b.f.Close()
		}
	}()
	return nil, err
}

// wallTimer is a time.Timer of d: the channel it fires on, and its stop.
func wallTimer(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// shutdown stops accepting and drains the queries in flight, then closes the decider, also when a query is still running
// in it past the drain bound: Close stops the decider's watchers, and is safe for that
// query (decider.Frontend.Close). Everything in it fits in shutdownBudget; a decider that is not closed by then is left to
// close on its own (Core's exit, or a restart that waits for it on s.closed).
func (s *server) shutdown() {
	s.once.Do(func() {
		now, timer := s.cfg.clock.now, s.cfg.clock.timer
		if now == nil {
			now = time.Now
		}
		if timer == nil {
			timer = wallTimer
		}
		deadline := now().Add(s.cfg.shutdownBudget)
		if !s.g.stop() {
			s.logf("queries are still running in the decider: closing it anyway")
		}
		s.g.installRouter(nil, nil)
		closed := make(chan struct{})
		s.closed = closed
		go func() { s.frontend.Close(); close(closed) }()
		expired, stopTimer := timer(max(deadline.Sub(now()), 0))
		defer stopTimer()
		select {
		case <-closed:
		case <-expired:
			s.logf("the decider did not close within %s: leaving it to the exit", s.cfg.shutdownBudget)
		}
	})
}

var errInterrupted = errors.New("interrupted while the decider booted")

// binderTimeout bounds a Binder's answer: the Outpost reads config.xml, and in Standalone stops Unbound first.
const binderTimeout = 60 * time.Second

// untilInterrupted is a context that ends after d, or once interrupt closes.
func untilInterrupted(interrupt <-chan struct{}, d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	go func() {
		select {
		case <-interrupt:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// half is the plain DNS listener on ap in listeners, added when there is none yet.
func half(halves map[netip.AddrPort]*plainListener, listeners *[]*plainListener, ap netip.AddrPort) *plainListener {
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	l, ok := halves[ap]
	if !ok {
		l = &plainListener{}
		halves[ap] = l
		*listeners = append(*listeners, l)
	}
	return l
}
