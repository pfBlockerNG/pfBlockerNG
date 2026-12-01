package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"sync"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// snapshotFile is the DNSBL snapshot the Update worker writes into Core's state directory (update.DNSBLSet.Snapshot).
const snapshotFile = "dnsbl.snapshot"

// pfbDNS is pfB-DNS in Core's process (#4303 slice B-c): the gateway, and what Core tells it.
type pfbDNS struct {
	gateway  *dns.Gateway
	snapshot string
	settings *settings.Store
	store    *resources.Store // nil without --resource-dir: no temporary unlocks
	log      *log.Logger      // the gateway's lines, without Core's prefix: pfBlockerNG reads them as pfb-dns wrote them
	ctx      context.Context  // Core's run: its end ends a boot that has not finished
	logDir   string           // Core's --log-dir, which a restart's flags do not carry

	kick chan struct{} // the worker (serve) has something to tell the gateway
	mu   sync.Mutex
	want struct{ settings, unlocks, reload bool } // what the worker is to tell the gateway
	// what the gateway was given last: a boot's source, or a change the worker told it
	served struct {
		dns, policy map[string]any
		unlocks     []string
		snapshot    os.FileInfo
	}
}

// dnsSettings is the dns and policy/dnsbl projections Core holds; their defaults while the settings are not initialized.
func (h *pfbDNS) dnsSettings() (dnsValues, policy map[string]any) {
	return h.projection("dns"), h.projection("policy/dnsbl")
}

func (h *pfbDNS) projection(id string) map[string]any {
	if values, err := h.settings.GetClear(id); err == nil {
		return values
	}
	values := map[string]any{}
	for _, p := range h.settings.Schema().Projections {
		if p.ID == id {
			for _, f := range p.Fields {
				values[f.Name] = f.Default
			}
		}
	}
	return values
}

// unlocks is the domains of the temporary unlocks Core holds.
func (h *pfbDNS) unlocks() []string {
	if h.store == nil {
		return nil
	}
	held, err := dnsbl.Unlocks(h.store)
	if err != nil {
		h.log.Printf("the temporary unlocks cannot be read, none is served: %v", err)
	}
	domains := make([]string, len(held))
	for i, u := range held {
		domains[i] = u.Domain
	}
	return domains
}

// start starts the gateway on the snapshot, the settings and the unlocks Core holds; a gateway that does not serve is logged,
// and Core serves on without it.
func (h *pfbDNS) start() {
	h.setMemoryLimit()
	if err := h.gateway.Start(h.source(), h.ctx.Done(), h.log.Printf); err != nil {
		h.log.Print(err)
	}
}

// source is what the gateway boots its decider from: the snapshot file, and the settings and unlocks Core holds now.
func (h *pfbDNS) source() decider.Options {
	dnsValues, policy := h.dnsSettings()
	unlocks := h.unlocks()
	snapshot, _ := os.Stat(h.snapshot)
	h.mu.Lock()
	h.served.dns, h.served.policy, h.served.unlocks, h.served.snapshot = dnsValues, policy, unlocks, snapshot
	h.mu.Unlock()
	return decider.Options{Snapshot: h.snapshot, DNS: dnsValues, Policy: policy, Unlocks: unlocks, Logf: h.log.Printf}
}

// tell has the worker (serve) tell the gateway what changed: the settings, the unlocks, or, once an Update is done, whatever it
// left. It never waits for the gateway, which may be booting.
func (h *pfbDNS) tell(settings, unlocks, reload bool) {
	h.mu.Lock()
	h.want.settings = h.want.settings || settings
	h.want.unlocks = h.want.unlocks || unlocks
	h.want.reload = h.want.reload || reload
	h.mu.Unlock()
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// serve tells the gateway, one change at a time and each coalesced with those that came meanwhile, what tell asked for, until
// Core's run ends.
func (h *pfbDNS) serve() {
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-h.kick:
		}
		h.mu.Lock()
		want := h.want
		h.want.settings, h.want.unlocks, h.want.reload = false, false, false
		h.mu.Unlock()
		h.apply(want.settings || want.reload, want.unlocks || want.reload, want.reload)
	}
}

// apply serves what Core holds that the gateway was not given yet: the settings (only changed ones, so that a runtime control
// change survives), and after an Update the snapshot it wrote (only a new file: a load holds a second generation) with the
// unlocks, which an Update re-locks; or the unlocks alone. A snapshot that does not load keeps the generation served: the
// decider logs which.
func (h *pfbDNS) apply(changed, unlocks, reload bool) {
	h.mu.Lock()
	served := h.served
	h.mu.Unlock()
	if changed {
		dnsValues, policy := h.dnsSettings()
		if !reflect.DeepEqual(dnsValues, served.dns) || !reflect.DeepEqual(policy, served.policy) {
			if err := h.gateway.SetSettings(dnsValues, policy); err != nil {
				h.log.Printf("the settings are not served, the ones served stay: %v", err)
			} else {
				h.mu.Lock()
				h.served.dns, h.served.policy = dnsValues, policy
				h.mu.Unlock()
			}
		}
	}
	if !unlocks {
		return
	}
	held := h.unlocks()
	if snapshot, _ := os.Stat(h.snapshot); reload && snapshot != nil && (served.snapshot == nil || !os.SameFile(snapshot, served.snapshot) ||
		snapshot.ModTime() != served.snapshot.ModTime() || snapshot.Size() != served.snapshot.Size()) {
		h.mu.Lock()
		h.served.unlocks, h.served.snapshot = held, snapshot
		h.mu.Unlock()
		_ = h.gateway.Reload(held)
		return
	}
	if !slices.Equal(held, served.unlocks) {
		h.mu.Lock()
		h.served.unlocks = held
		h.mu.Unlock()
		h.gateway.SetUnlocks(held)
	}
}

// reload serves what an Update leaves (tell): the settings Core read again for it, whatever changed config.xml (a restore, an HA
// sync, a script; not only a page that sent SettingsChanged), and the snapshot it wrote.
func (h *pfbDNS) reload() { h.tell(false, false, true) }

// wrap has SettingsChanged and SetTemporaryUnlocks tell the gateway what they changed, once they succeeded.
func (h *pfbDNS) wrap(methods map[string]method) {
	for name, after := range map[string]func(){
		"SettingsChanged":     func() { h.tell(true, false, false) },
		"SetTemporaryUnlocks": func() { h.tell(false, true, false) },
	} {
		m := methods[name]
		call := m.call
		m.call = func(ctx context.Context, params []byte) (any, error) {
			res, err := call(ctx, params)
			if err == nil {
				after()
			}
			return res, err
		}
		methods[name] = m
	}
	// RestartDNS (#4303): every start, restart and stop of pfB-DNS while Core runs; it answers once the gateway serving has stopped,
	// and the caller waits for the next one's ready file
	methods["RestartDNS"] = method{mutating: true, call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string   `json:"requestId"`
			Args      []string `json:"args"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		h.setMemoryLimit()
		if err := h.gateway.Restart(p.Args, h.logDir, h.source(), h.ctx.Done(), h.log.Printf); err != nil {
			return nil, newError(codeInvalidArgument, err.Error())
		}
		return struct{}{}, nil
	}}
}

// newPfbDNS is the host of gateway, a command line that asks for it, over Core's state directory, settings and store.
func newPfbDNS(ctx context.Context, gateway *dns.Gateway, stateDir, logDir string, st *settings.Store, store *resources.Store, logger *log.Logger) *pfbDNS {
	h := &pfbDNS{gateway: gateway, snapshot: filepath.Join(stateDir, snapshotFile), settings: st, store: store, log: logger, ctx: ctx,
		logDir: logDir, kick: make(chan struct{}, 1)}
	go h.serve()
	return h
}

// memoryLimit is Core's soft memory limit while it hosts pfB-DNS: half the box's RAM, so that the collector works harder
// before the two DNSBL generations of a swap take the rest of the box; none when the RAM is unknown.
func memoryLimit(total uint64, known bool) (int64, bool) {
	if !known || total == 0 {
		return 0, false
	}
	return int64(total / 2), true
}

// setMemoryLimit sets memoryLimit for the box Core runs on.
func (h *pfbDNS) setMemoryLimit() {
	if limit, ok := memoryLimit(decider.TotalRAM()); ok {
		debug.SetMemoryLimit(limit)
		h.log.Printf("pfB-DNS: soft memory limit %d MiB", limit>>20)
	}
}
