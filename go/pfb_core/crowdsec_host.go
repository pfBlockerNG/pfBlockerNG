package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// crowdSecRetry is how long a bouncer that could not start, or stopped on a panic, waits before Core starts it again.
const crowdSecRetry = 30 * time.Second

// bouncer is a CrowdSec bouncer, running or stopped (crowdsec.Bouncer; a fake in tests).
type bouncer interface {
	Stop()
	Done() <-chan struct{}
	CheckSPOA(ctx context.Context, ip netip.Addr, msg spoa.Message, listsBan, permitted bool) ([]spoa.Action, bool)
	Status() *crowdsec.Status
	Banned(ip netip.Addr) (ban crowdsec.Ban, known bool)
}

// crowdSecHost is the CrowdSec bouncer in Core's process (#4303 slice C): it runs while pfBlockerNG and the bouncer are on and a key
// is stored, with the Config the crowdsec settings make, and is started again with each change of it. Stopping keeps the pf tables
// enforced; only turning the bouncer off empties them.
type crowdSecHost struct {
	settings *settings.Store
	start    func(cfg crowdsec.Config, prev bouncer) (bouncer, error)
	flush    func() error                // empties both tables
	refused  func(err error, key string) // has the bouncer's own log say a start was refused
	logf     func(string, ...any)
	ctx      context.Context // Core's run

	captchaKeyFile string // the node's captcha cookie signing key, in Core's database folder (#4767)
	retry          time.Duration

	kick        chan struct{}
	mu          sync.Mutex // guards running, answers and flushed for the API's reads
	running     bouncer
	answers     bouncer          // answers the SPOA: running, or last while it is started again (#4805); nil for none
	cfg         *crowdsec.Config // what last runs or ran with
	last        bouncer          // the last bouncer that ran, running or stopped, for the next start (#4792); nil once off empties the tables
	flushed     bool             // the tables were emptied since the bouncer last ran; written with mu held
	failed      string           // the last start's error, logged once while it repeats
	flushFailed string           // the last flush's error, logged once while it repeats
	stopped     chan struct{}    // closed when the worker returned
}

// wanted is the Config the settings ask for; nil while the bouncer is off.
func (h *crowdSecHost) wanted() *crowdsec.Config {
	values, err := h.settings.GetClear("crowdsec")
	if err != nil {
		return nil
	}
	maint, err := h.settings.GetClear("maintenance")
	if err != nil {
		return nil
	}
	return bouncerConfig(values, maint, h.captchaKeyFile)
}

// bouncerConfig is the Config that the values of the projections crowdsec and maintenance ask for; nil while the bouncer is off.
func bouncerConfig(values, maint map[string]any, captchaKeyFile string) *crowdsec.Config {
	on, _ := maint["enabled"].(bool)
	enabled, _ := values["enabled"].(bool)
	str := func(name string) string { s, _ := values[name].(string); return s }
	if !on || !enabled || str("apiKey") == "" {
		return nil
	}
	cfg := &crowdsec.Config{APIURL: str("lapiUrl"), APIKey: str("apiKey"), LogLevel: str("logLevel")}
	if spoaOn, _ := values["spoa"].(bool); spoaOn {
		cfg.SPOA = true
		if cfg.AppSecURL = str("appsecUrl"); cfg.AppSecURL != "" {
			cfg.AppSecTimeout, cfg.AppSecFailureAction = str("appsecTimeout"), str("appsecFailureAction")
		}
		if cfg.CaptchaProvider = str("captchaProvider"); cfg.CaptchaProvider != "" {
			cfg.CaptchaSiteKey, cfg.CaptchaSecret, cfg.CaptchaKeyFile = str("captchaSiteKey"), str("captchaSecret"), captchaKeyFile
		}
	}
	return cfg
}

// crowdSecUnchanged is whether the settings in force and after both have the bouncer on, and the same of all that its tables come from (#6821).
func crowdSecUnchanged(before, after map[string]map[string]any) bool {
	was, is := bouncerConfig(before["crowdsec"], before["maintenance"], ""), bouncerConfig(after["crowdsec"], after["maintenance"], "")
	if was == nil || is == nil {
		return false
	}
	was.LogLevel = is.LogLevel
	return *was == *is
}

// tell has the worker look at the settings again; it never waits.
func (h *crowdSecHost) tell() {
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// serve is the worker: it brings the bouncer to what the settings ask for at each tell, and when the bouncer stopped on its own (a
// panic), could not start, or its tables could not be emptied, after h.retry; it stops the bouncer when Core's run ends, keeping
// the tables as they are.
func (h *crowdSecHost) serve() {
	defer close(h.stopped)
	var retry <-chan time.Time
	for {
		var died <-chan struct{}
		if h.running != nil {
			died = h.running.Done()
		}
		select {
		case <-h.ctx.Done():
			if h.running != nil {
				h.running.Stop()
			}
			return
		case <-h.kick:
		case <-retry:
			retry = nil
		case <-died:
			h.logf("CrowdSec: the bouncer stopped; it starts again in %s", h.retry)
			h.running.Stop() // ends what it left running
			h.set(nil, h.last)
			retry = time.After(h.retry)
			continue
		}
		ok := false
		contain.Do(h.logf, "CrowdSec", func() { ok = h.apply() })
		if !ok {
			retry = time.After(h.retry)
		}
	}
}

// set records the running bouncer and the one that answers the SPOA. Only the worker writes them; mu is for the API's reads.
func (h *crowdSecHost) set(running, answers bouncer) {
	h.mu.Lock()
	h.running, h.answers = running, answers
	h.mu.Unlock()
}

func (h *crowdSecHost) setFlushed(to bool) {
	h.mu.Lock()
	h.flushed = to
	h.mu.Unlock()
}

// apply brings the bouncer to what the settings ask for; false when it should run and could not start, or should not and its
// tables could not be emptied.
func (h *crowdSecHost) apply() bool {
	want := h.wanted()
	if h.running != nil && want != nil && *want == *h.cfg {
		return true
	}
	if h.running != nil {
		h.running.Stop()
	}
	if want == nil {
		h.failed = "" // a refusal after the bouncer was off is logged again
		return h.off()
	}
	var answers bouncer
	if h.last != nil && want.SPOA && crowdsec.SameLAPI(want, h.cfg) {
		answers = h.last // its decisions are still the LAPI's, as the tables' are
	}
	h.set(nil, answers)
	b, err := h.start(*want, h.last)
	if err != nil {
		config := errors.Is(err, crowdsec.ErrConfig) // the same Config is refused again: the bouncer is off until it changes
		if err.Error() != h.failed {
			why := crowdsec.Redact(err.Error(), want.APIKey)
			if config {
				h.logf("CrowdSec: the bouncer's settings are refused, and it stays off until they change: %s", why)
			} else {
				h.logf("CrowdSec: the bouncer could not start, and is tried again every %s: %s", h.retry, why)
			}
			h.refused(err, want.APIKey)
			h.failed = err.Error()
		}
		if config {
			return h.off()
		}
		return false
	}
	h.failed, h.flushFailed = "", ""
	h.set(b, b)
	h.last, h.cfg = b, want
	h.setFlushed(false)
	return true
}

// off empties the tables once while the bouncer is off; false when they could not be emptied (a failure logged once).
func (h *crowdSecHost) off() bool {
	h.last = nil // the next bouncer's SPOA starts empty, as its tables do
	h.set(nil, nil)
	if h.flushed {
		return true
	}
	if err := h.flush(); err != nil {
		if err.Error() != h.flushFailed {
			h.logf("CrowdSec: the bouncer is off, and its tables could not be emptied: %v", err)
			h.flushFailed = err.Error()
		}
		return false
	}
	h.setFlushed(true)
	h.flushFailed = ""
	return true
}

// checkSPOA is CrowdSec's answer to Core's SPOA listener (crowdsec.Bouncer.CheckSPOA), from the last bouncer while it is
// started again on the same LAPI connection; nothing while none answers.
func (h *crowdSecHost) checkSPOA(ctx context.Context, ip netip.Addr, msg spoa.Message, listsBan, permitted bool) ([]spoa.Action, bool) {
	h.mu.Lock()
	answers := h.answers
	h.mu.Unlock()
	if answers == nil {
		return nil, false
	}
	return answers.CheckSPOA(ctx, ip, msg, listsBan, permitted)
}

// banned is the ban that holds ip, a zero one for none, and whether Core can tell: without a bouncer it can once the tables were emptied.
func (h *crowdSecHost) banned(ip netip.Addr) (ban crowdsec.Ban, known bool) {
	h.mu.Lock()
	last, empty := h.answers, h.flushed
	h.mu.Unlock()
	if last == nil {
		return crowdsec.Ban{}, empty
	}
	return last.Banned(ip)
}

// status is the running bouncer's status; nil while none runs.
func (h *crowdSecHost) status() *crowdsec.Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running == nil {
		return nil
	}
	return h.running.Status()
}

// wrap has SettingsChanged tell the bouncer to look at its settings again once it succeeded, and adds CrowdSecStatus.
func (h *crowdSecHost) wrap(methods map[string]method) {
	m := methods["SettingsChanged"]
	call := m.call
	m.call = func(ctx context.Context, params []byte) (any, error) {
		res, err := call(ctx, params)
		if err == nil {
			h.tell()
		}
		return res, err
	}
	methods["SettingsChanged"] = m
	methods["CrowdSecStatus"] = method{call: func(_ context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		st := h.status()
		return struct {
			Running bool             `json:"running"`
			Status  *crowdsec.Status `json:"status"`
		}{st != nil, st}, nil
	}}
}

// newCrowdSecHost is the bouncer in Core: it starts once Core's settings ask for it, its lines going to
// the log port that openLog makes, at the level its settings name.
func newCrowdSecHost(ctx context.Context, st *settings.Store, dbDir string, openLog func(slog.Leveler) slog.Handler, logf func(string, ...any)) *crowdSecHost {
	var level slog.LevelVar
	port := openLog(&level)
	h := &crowdSecHost{settings: st, logf: logf, ctx: ctx, retry: crowdSecRetry, kick: make(chan struct{}, 1), stopped: make(chan struct{}),
		captchaKeyFile: filepath.Join(dbDir, "crowdsec_captcha.key"),
		start: func(cfg crowdsec.Config, prev bouncer) (bouncer, error) {
			p, _ := prev.(*crowdsec.Bouncer)
			return crowdsec.Start(cfg, port, &level, p)
		},
		refused: func(err error, key string) { crowdsec.Refused(err, key, port) },
		flush:   crowdsec.Flush}
	h.tell()
	go h.serve()
	return h
}

// stop waits for the worker, which Core's run ending stops, and the bouncer with it.
func (h *crowdSecHost) stop() { <-h.stopped }
