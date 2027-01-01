// Package crowdsec is pfBlockerNG's CrowdSec firewall bouncer (docs/specs/crowdsec-integration.md, D1), a module of Core's process
// (#4303): it polls a CrowdSec Local API for active bans and keeps two pf tables equal to them, and optionally answers Core's HAProxy
// SPOA listener from them (CheckSPOA).
package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime/debug"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

const version = "0.1.0" // the LAPI's User-Agent and usage-metrics type carry it

// ErrConfig is a start refused for its Config: the same Config is refused again.
var ErrConfig = errors.New("config")

// Bouncer is one run of the bouncer with one Config.
type Bouncer struct {
	d      *daemon
	cancel context.CancelFunc
	done   chan struct{}
}

// Start checks cfg, creates both tables and starts the bouncer. Its lines go to the platform's log port, whose level it sets to cfg's.
// prev, when set, is the stopped bouncer this one replaces: on the same LAPI connection, the SPOA answers from its decisions until
// the first pull replaces them, as the tables keep what they hold (#4792).
func Start(cfg Config, port slog.Handler, level *slog.LevelVar, prev *Bouncer) (*Bouncer, error) {
	return start(cfg, port, level, outpostTables{}, prev)
}

func start(cfg Config, port slog.Handler, level *slog.LevelVar, tables Tables, prev *Bouncer) (*Bouncer, error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	level.Set(cfg.level)
	log := slog.New(port)
	api, err := newLAPIClient(&cfg)
	if err != nil {
		return nil, err
	}
	d := newDaemon(&cfg, log, tables, api, time.Now)
	d.after = time.After
	if prev != nil && prev.d.spoa != nil && d.spoa != nil && SameLAPI(prev.d.cfg, &cfg) {
		d.spoa.trees.Store(prev.d.spoa.trees.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := d.setup(ctx); err != nil {
		cancel()
		return nil, err
	}
	d.publishStatus() // Core reports the bouncer running before its first pull ends
	b := &Bouncer{d: d, cancel: cancel, done: make(chan struct{})}
	logFiltered(log, cfg.APIKey, slog.LevelInfo, "pfb_crowdsec {version} starting: LAPI {url}, tables {v4} and {v6}, every {interval}",
		"url", cfg.APIURL, "version", version, "v4", tableV4, "v6", tableV6, "interval", interval)
	go func() {
		defer close(b.done)
		defer func() {
			if r := recover(); r != nil {
				logFiltered(log, cfg.APIKey, slog.LevelError, "stopped on a panic: {panic}\n{stack}", "panic", r, "stack", string(debug.Stack()))
			}
		}()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		usage := time.NewTicker(usageInterval)
		defer usage.Stop()
		status := time.NewTicker(interval)
		defer status.Stop()
		d.run(ctx, ticker.C, usage.C, status.C, nil)
		log.Info("stopped")
	}()
	return b, nil
}

// Refused has the bouncer's log say that a start was refused, and why. Core calls it once per refusal it has not seen last.
func Refused(err error, key string, port slog.Handler) {
	logFiltered(slog.New(port), key, slog.LevelError, "not started: {err}", "err", err)
}

// Stop stops the bouncer and waits for it.
func (b *Bouncer) Stop() {
	b.cancel()
	<-b.done
}

// Done is closed once the bouncer stopped: by Stop, or on a panic.
func (b *Bouncer) Done() <-chan struct{} { return b.done }

// CheckSPOA answers Core's SPOA listener for the client ip (invalid: the request named none), CrowdSec's variables crowdsec.* and the one
// remediation; AppSec runs only when the lists did not ban (listsBan) and the decisions let the client in, which
// they do for an address that a Permit group lets in before them (permitted). Nothing while the bouncer's SPOA is off.
func (b *Bouncer) CheckSPOA(ctx context.Context, ip netip.Addr, msg spoa.Message, listsBan, permitted bool) ([]spoa.Action, bool) {
	if b.d.spoa == nil {
		return nil, false
	}
	return b.d.spoa.check(ctx, ip, msg, listsBan, permitted)
}

// Ban is an active ban: its address or network, and the origin and the scenario of its first decision.
type Ban struct {
	Entry            netip.Prefix
	Origin, Scenario string
}

// Banned is the ban that holds ip, a zero one for none, of those the bouncer keeps its table to. Not known: no pull has succeeded, and the
// tables hold what an earlier bouncer left there; or the last write to the table failed.
func (b *Bouncer) Banned(ip netip.Addr) (ban Ban, known bool) { return b.d.banned(ip) }

// Status is the bouncer's last published status; nil before its first.
func (b *Bouncer) Status() *Status { return b.d.status.Load() }

// Flush empties both tables, where they exist: the bouncer was turned off, and enforces nothing.
func Flush() error { return flush(outpostTables{}) }
