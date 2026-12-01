package dns

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"sync"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// Gateway is pfB-DNS as Core runs it in its own process (#4303): the gateway's flags on Core's command line, the DNSBL decider's
// data from the snapshot file the Update worker writes, its settings and unlocks from Core. Its methods are safe for any
// goroutine; one that comes while Start boots waits for it, so that nothing Core says is lost.
type Gateway struct {
	cfg     config
	finish  func() error
	restart sync.Mutex // held by a Start or a Restart from its stop to the end of its boot: one at a time
	mu      sync.Mutex
	srv     *server // nil: not serving
}

// Flags registers the gateway's flags on Core's fs: every one but --log-dir, which is Core's own and which Start is given.
func Flags(fs *flag.FlagSet) *Gateway {
	g := &Gateway{cfg: defaultConfig()}
	g.finish = bindFlags(fs, &g.cfg, false)
	return g
}

// Wanted is whether the command line asks for the gateway: an address to serve plain DNS on.
func (g *Gateway) Wanted() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.cfg.listen) > 0 || len(g.cfg.listen53) > 0
}

// Check validates the gateway's flags, logDir being Core's --log-dir: a usage error.
func (g *Gateway) Check(logDir string) error {
	g.cfg.logDir = logDir
	return g.finish()
}

// Start binds the listeners and boots the decider with source (its snapshot file, Core's settings and unlocks), logging each
// line to logf, and returns once the gateway serves or cannot; interrupt closing ends a boot that has not finished. The
// gateway serves without whatever it cannot have, the DNSBL included (issue #3848); an error is a gateway that does not serve,
// or one that serves already, which stays as it is.
func (g *Gateway) Start(source decider.Options, interrupt <-chan struct{}, logf func(format string, args ...any)) error {
	g.restart.Lock()
	defer g.restart.Unlock()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.boot(source, interrupt, logf)
}

// boot is Start's; the caller holds mu.
func (g *Gateway) boot(source decider.Options, interrupt <-chan struct{}, logf func(format string, args ...any)) error {
	if g.srv != nil {
		return errors.New("pfb_dns_gateway: already serving")
	}
	cfg := g.cfg
	cfg.source, cfg.interrupt = source, interrupt
	srv, err := start(cfg, logf)
	if err != nil {
		return fmt.Errorf("pfb_dns_gateway: %w", err)
	}
	g.srv = srv
	return nil
}

// ErrUsage is a Restart whose flags the gateway refuses: nothing changed.
var ErrUsage = errors.New("pfB-DNS flags refused")

// Restart serves args, the gateway's flags as Core's command line carries them (every one but --log-dir: logDir), in place of the ones
// it serves (#4303): it returns once the gateway serving now has stopped (its ready file gone), and the next one boots in the
// background once the old decider is closed, after any start or restart before it; no address to serve leaves it stopped. Flags it
// refuses (ErrUsage) change nothing. A next gateway that does not serve is logged to logf.
func (g *Gateway) Restart(args []string, logDir string, source decider.Options, interrupt <-chan struct{}, logf func(format string, args ...any)) error {
	fs := flag.NewFlagSet("pfB-DNS", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	next := Flags(fs)
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: %q is no flag", ErrUsage, fs.Arg(0))
	}
	if next.Wanted() {
		if err := next.Check(logDir); err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
	}
	g.restart.Lock()
	g.mu.Lock() // held until the next gateway serves or cannot: what Core says meanwhile waits for it
	closed := g.stopLocked()
	next.cfg.seams = g.cfg.seams
	g.cfg = next.cfg
	go func() {
		defer g.restart.Unlock()
		defer g.mu.Unlock()
		select { // one decider in the process at a time: the old one's Close may outlast the stop's budget
		case <-closed:
		case <-interrupt:
			return
		}
		if next.Wanted() {
			if err := g.boot(source, interrupt, logf); err != nil {
				logf("%v", err)
			}
		}
	}()
	return nil
}

// Stop drains the queries in flight and closes the decider (server.shutdown).
func (g *Gateway) Stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopLocked()
}

// stopLocked is Stop, under mu; it returns what closes once the decider is closed.
func (g *Gateway) stopLocked() <-chan struct{} {
	if g.srv == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	g.srv.shutdown()
	closed := g.srv.closed
	g.srv = nil
	return closed
}

// overlay is what the real decider takes from Core while it serves (decider.Frontend).
type overlay interface {
	Reload(unlocks []string) error
	SetSettings(dns, policy map[string]any) error
	SetUnlocks(unlocks []string)
}

// decider is the serving decider that takes Core's changes; nil when the gateway does not serve or booted no module.
func (g *Gateway) decider() overlay {
	if g.srv == nil {
		return nil
	}
	o, _ := g.srv.frontend.(overlay)
	return o
}

var errNotServing = errors.New("pfB-DNS is not serving")

// Reload loads the snapshot file again, with unlocks, the temporary unlocks Core holds now: Core's Update is done.
func (g *Gateway) Reload(unlocks []string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d := g.decider(); d != nil {
		return d.Reload(unlocks)
	}
	return errNotServing
}

// SetSettings serves Core's dns and policy/dnsbl projections now.
func (g *Gateway) SetSettings(dns, policy map[string]any) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d := g.decider(); d != nil {
		return d.SetSettings(dns, policy)
	}
	return nil
}

// SetUnlocks serves the temporary unlocks Core holds now, the whole set.
func (g *Gateway) SetUnlocks(unlocks []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d := g.decider(); d != nil {
		d.SetUnlocks(unlocks)
	}
}
