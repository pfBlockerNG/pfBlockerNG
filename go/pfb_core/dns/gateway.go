package dns

import (
	"errors"
	"flag"
	"fmt"
	"sync"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// Gateway is pfB-DNS as Core runs it in its own process (#4303): the gateway's flags on Core's command line, the DNSBL decider's
// data from the snapshot file the Update worker writes, its settings and unlocks from Core. Its methods are safe for any
// goroutine; one that comes while Start boots waits for it, so that nothing Core says is lost.
type Gateway struct {
	cfg    config
	finish func() error
	mu     sync.Mutex
	srv    *server // nil: not serving
}

// Flags registers the gateway's flags on Core's fs: every one but --log-dir, which is Core's own and which Start is given.
func Flags(fs *flag.FlagSet) *Gateway {
	g := &Gateway{cfg: defaultConfig()}
	g.finish = bindFlags(fs, &g.cfg, false)
	return g
}

// Wanted is whether the command line asks for the gateway: an address to serve plain DNS on.
func (g *Gateway) Wanted() bool { return len(g.cfg.listen) > 0 || len(g.cfg.listen53) > 0 }

// Check validates the gateway's flags, logDir being Core's --log-dir: a usage error.
func (g *Gateway) Check(logDir string) error {
	g.cfg.logDir = logDir
	return g.finish()
}

// Start binds the listeners and boots the decider with source (its snapshot file, Core's settings and unlocks), logging each
// line to logf, and returns once the gateway serves or cannot; interrupt closing ends a boot that has not finished. The
// gateway serves without whatever it cannot have, the DNSBL included (issue #3848); an error is a gateway that does not serve.
func (g *Gateway) Start(source decider.Options, interrupt <-chan struct{}, logf func(format string, args ...any)) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	cfg := g.cfg
	cfg.source, cfg.interrupt = source, interrupt
	srv, err := start(cfg, logf)
	if err != nil {
		return fmt.Errorf("pfb_dns_gateway: %w", err)
	}
	g.srv = srv
	return nil
}

// Stop drains the queries in flight and closes the decider (server.shutdown).
func (g *Gateway) Stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.srv != nil {
		g.srv.shutdown()
		g.srv = nil
	}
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
