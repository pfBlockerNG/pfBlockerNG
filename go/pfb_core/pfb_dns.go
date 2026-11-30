package main

import (
	"context"
	"errors"
	"log"
	"path/filepath"
	"runtime/debug"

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
	return decider.Options{Snapshot: h.snapshot, DNS: dnsValues, Policy: policy, Unlocks: h.unlocks(), Logf: h.log.Printf}
}

// reload serves what an Update leaves: the settings Core read again for it, whatever changed config.xml (a restore, an HA sync, a
// script; not only a page that sent SettingsChanged), and the snapshot it wrote; one that does not load keeps the generation served.
// The decider logs which.
func (h *pfbDNS) reload() {
	if err := h.gateway.SetSettings(h.dnsSettings()); err != nil {
		h.log.Printf("the settings are not served, the ones served stay: %v", err)
	}
	_ = h.gateway.Reload(h.unlocks())
}

// wrap has SettingsChanged and SetTemporaryUnlocks tell the gateway what they changed, once they succeeded.
func (h *pfbDNS) wrap(methods map[string]method) {
	for name, after := range map[string]func(){
		"SettingsChanged": func() {
			if err := h.gateway.SetSettings(h.dnsSettings()); err != nil {
				h.log.Printf("the settings are not served, the ones served stay: %v", err)
			}
		},
		"SetTemporaryUnlocks": func() { h.gateway.SetUnlocks(h.unlocks()) },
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
	// GetDNS (#4303): Core is the truth of what pfB-DNS serves, as its command line no longer says after a RestartDNS
	methods["GetDNS"] = method{call: func(_ context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		serving, args := h.gateway.Serving()
		return struct {
			Serving bool     `json:"serving"`
			Args    []string `json:"args"`
		}{serving, args}, nil
	}}
	// RestartDNS (#4303): the apply inside an Update restarts the gateway alone, with the flags it regenerated Core's script with
	methods["RestartDNS"] = method{mutating: true, call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string   `json:"requestId"`
			Args      []string `json:"args"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		h.setMemoryLimit()
		err := h.gateway.Restart(p.Args, h.logDir, h.source(), h.ctx.Done(), h.log.Printf)
		if errors.Is(err, dns.ErrUsage) {
			return nil, newError(codeInvalidArgument, err.Error())
		}
		if err != nil { // as at Core's start: a gateway that does not serve is logged, and the caller's readiness wait finds it
			h.log.Print(err)
		}
		return struct{}{}, nil
	}}
}

// newPfbDNS is the host of gateway, a command line that asks for it, over Core's state directory, settings and store.
func newPfbDNS(ctx context.Context, gateway *dns.Gateway, stateDir, logDir string, st *settings.Store, store *resources.Store, logger *log.Logger) *pfbDNS {
	return &pfbDNS{gateway: gateway, snapshot: filepath.Join(stateDir, snapshotFile), settings: st, store: store, log: logger, ctx: ctx,
		logDir: logDir}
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
