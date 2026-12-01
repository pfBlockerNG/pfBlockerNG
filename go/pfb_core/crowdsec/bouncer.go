// Package crowdsec is pfBlockerNG's CrowdSec firewall bouncer (docs/specs/crowdsec-integration.md, D1), a module of Core's process
// (#4303): it polls a CrowdSec Local API for active bans and keeps two pf tables equal to them, and optionally answers HAProxy SPOA
// lookups against them.
package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"runtime/debug"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

const (
	version      = "0.1.0" // the LAPI's User-Agent and usage-metrics type carry it
	pfctlPath    = "/sbin/pfctl"
	pfDevice     = "/dev/pf"
	pfctlTimeout = time.Minute
)

// ErrConfig is a start refused for its Config: the same Config is refused again.
var ErrConfig = errors.New("config")

// Bouncer is one run of the bouncer with one Config.
type Bouncer struct {
	d        *daemon
	cancel   context.CancelFunc
	done     chan struct{}
	reloaded chan struct{}
}

// Start checks cfg, creates both tables and starts the bouncer. Its lines go to syslog (facility daemon, tag pfb_crowdsec) when
// dial is set, else, and whenever syslog does not take a line, to out.
func Start(cfg Config, out io.Writer, dial func() (*syslog.Writer, error)) (*Bouncer, error) {
	return start(cfg, out, dial, pfctlPath, pfDevice)
}

func start(cfg Config, out io.Writer, dial func() (*syslog.Writer, error), pfctlBin, device string) (*Bouncer, error) {
	fail := func(err error) (*Bouncer, error) { return nil, err }
	if err := cfg.validate(); err != nil {
		return fail(fmt.Errorf("%w: %w", ErrConfig, err))
	}
	log := newLogger(out, cfg.level)
	log.toSyslog(dial)
	log.setSecret(cfg.APIKey)
	fail = func(err error) (*Bouncer, error) {
		log.close()
		return nil, err
	}
	if err := preflight(pfctlBin, device); err != nil {
		return fail(err)
	}
	api, err := newLAPIClient(&cfg)
	if err != nil {
		return fail(err)
	}
	d := newDaemon(&cfg, log, &pfctl{r: execRunner{path: pfctlBin, timeout: pfctlTimeout}}, api, time.Now)
	ctx, cancel := context.WithCancel(context.Background())
	if err := d.setup(ctx); err != nil {
		cancel()
		return fail(err)
	}
	d.publishStatus() // Core reports the bouncer running before its first pull ends
	var spoaDone chan error
	if d.spoa != nil {
		srv, err := spoa.Listen(spoa.ServerConfig{Listen: cfg.SPOAListen, Logf: log.warnf, Handler: d.spoa.Handle})
		if err != nil {
			cancel()
			return fail(fmt.Errorf("spoa listener on %s: %w", cfg.SPOAListen, err))
		}
		d.spoaSrv = srv
		spoaDone = make(chan error, 1)
		go func() { spoaDone <- srv.Serve(ctx) }()
		log.infof("SPOA listener serving on %s (appsec=%t)", cfg.SPOAListen, d.spoa.appSec != nil)
	}
	b := &Bouncer{d: d, cancel: cancel, done: make(chan struct{}), reloaded: make(chan struct{}, 1)}
	log.infof("pfb_crowdsec %s starting: LAPI %s, tables %s and %s, every %s", version, cfg.APIURL, tableV4, tableV6, interval)
	go func() {
		defer close(b.done)
		defer log.close() // after the panic's line, if any
		defer func() {
			if r := recover(); r != nil {
				log.errorf("stopped on a panic: %v\n%s", r, debug.Stack())
			}
		}()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		usage := time.NewTicker(usageInterval)
		defer usage.Stop()
		status := time.NewTicker(interval)
		defer status.Stop()
		d.run(ctx, ticker.C, usage.C, status.C, b.reloaded, nil)
		if spoaDone != nil {
			if err := <-spoaDone; err != nil {
				log.warnf("SPOA listener exited: %v", err)
			}
		}
		log.infof("stopped")
	}()
	return b, nil
}

// Refused has the bouncer's log (as Start opens it, key redacted) say that a start was refused, and why. Core calls it once per
// refusal it has not seen last.
func Refused(err error, key string, out io.Writer, dial func() (*syslog.Writer, error)) {
	log := newLogger(out, levelError)
	log.toSyslog(dial)
	log.setSecret(key)
	log.errorf("not started: %v", err)
	log.close()
}

// Stop stops the bouncer and waits for it.
func (b *Bouncer) Stop() {
	b.cancel()
	<-b.done
}

// Done is closed once the bouncer stopped: by Stop, or on a panic.
func (b *Bouncer) Done() <-chan struct{} { return b.done }

// FilterReloaded has the bouncer check its tables at once: a filter reload empties them. It never waits.
func (b *Bouncer) FilterReloaded() {
	select {
	case b.reloaded <- struct{}{}:
	default:
	}
}

// Status is the bouncer's last published status; nil before its first.
func (b *Bouncer) Status() *Status { return b.d.status.Load() }

// Flush empties both tables, when pf is there and they exist: the bouncer was turned off, and enforces nothing.
func Flush() error { return flush(pfctlPath, pfDevice) }

func flush(pfctlBin, device string) error {
	if preflight(pfctlBin, device) != nil {
		return nil
	}
	pf := &pfctl{r: execRunner{path: pfctlBin, timeout: pfctlTimeout}}
	ctx := context.Background()
	have, err := pf.tables(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, table := range []string{tableV4, tableV6} {
		if _, ok := have[table]; ok {
			errs = append(errs, pf.flush(ctx, table))
		}
	}
	return errors.Join(errs...)
}

// preflight checks for an executable pfctl and the pf device.
func preflight(pfctl, device string) error {
	info, err := os.Stat(pfctl)
	if err != nil {
		return fmt.Errorf("%s: %w", pfctl, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not an executable file", pfctl)
	}
	if _, err := os.Stat(device); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s does not exist: pf is not available", device)
		}
		return fmt.Errorf("%s: %w", device, err)
	}
	return nil
}
