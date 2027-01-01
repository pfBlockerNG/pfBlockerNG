package decider

import (
	"maps"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Held is the DNSBL Control state (#4584): what the control commands set, and when the timed ones end. Core holds one for as
// long as it runs and gives it to each decider it boots (Frontend.Hold); the zero value holds nothing. Nothing is written to disk.
type Held struct {
	mu       sync.Mutex // taken with a module's publishMu held, never the other way round
	disabled bool
	bypass   map[string]heldBypass // by client IP
	ends     map[string]time.Time  // by timer name: what controlThread calls running
}

// heldBypass is the last bypass command for one IP: on the Group Policy bypass list or off it, and whether the settings' list
// held the IP then. The list wins over the command once that changes. stays is that a command with no time had put the IP on before a timed
// one, whose end leaves it there (issue #5678).
type heldBypass struct{ on, configured, stays bool }

// The names of the control timers: one for a timed disable, and one per IP for a timed bypass.
const (
	sleepTimer  = "sleep"
	bypassTimer = "addbypass"
)

func (h *Held) disable(disabled bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.disabled = disabled
}

// setBypass holds b, of a command with a time or not, for ip in place of any earlier command for it, whose timer ends nothing any more.
func (h *Held) setBypass(ip string, b heldBypass, timed bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b.stays = timed && h.bypass[ip].on
	h.clear(bypassTimer + ip)
	if h.bypass == nil {
		h.bypass = map[string]heldBypass{}
	}
	h.bypass[ip] = b
}

// cancel has the timer name end nothing any more.
func (h *Held) cancel(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.ends, name)
}

// clear ends what the timer name is for, and that timer; the caller holds mu.
func (h *Held) clear(name string) {
	if ip, bypass := strings.CutPrefix(name, bypassTimer); bypass {
		if b := h.bypass[ip]; b.stays {
			b.stays = false
			h.bypass[ip] = b
		} else {
			delete(h.bypass, ip)
		}
	} else {
		h.disabled = false
	}
	delete(h.ends, name)
}

// bypassed is whether a command keeps ip on the Group Policy bypass list.
func (h *Held) bypassed(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.bypass[ip].on
}

// end is clear for the timer name that ends at end; false when that timer no longer runs.
func (h *Held) end(name string, end time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.ends[name].Equal(end) {
		return false
	}
	h.clear(name)
	return true
}

// putOn puts what is held on next, about to be published with settings set. DNSBL Control off in set clears all that is held, what
// ran out is ended, and an IP that the settings' list has taken in or dropped since its command is left to that list.
func (h *Held) putOn(next *snapshot, set *pfbSettings) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !set.pythonControl {
		h.disabled, h.bypass, h.ends = false, nil, nil
		set.dnsblDisabled = false
		return
	}
	now := time.Now()
	for name, end := range h.ends { // what ran out with no decider to time it, or is about to be ended by its timer
		// a reload carries what the live generation has, the command too, and leaves both to the timer
		if !next.carryRuntime && !end.After(now) {
			h.clear(name)
		}
	}
	if set.dnsblDisabled = h.disabled; h.disabled {
		set.blocking(false)
	}
	if len(h.bypass) == 0 {
		return
	}
	set.gpListDB = true
	next.gpListDB = maps.Clone(next.gpListDB)
	for ip, b := range h.bypass {
		switch _, configured := next.gpConfigured[ip]; {
		case configured != b.configured:
			delete(h.bypass, ip)
			delete(h.ends, bypassTimer+ip)
		case b.on:
			next.gpListDB[ip] = 0
		default:
			delete(next.gpListDB, ip)
		}
	}
}

// Hold has the decider take h as its control state, and dns and policy as SetSettings does: once it returns, what h holds under
// them is in effect, each timed command until the end it was given, and the decider's own commands are held in h. A decider
// without the module has nothing to control: it only has h take these settings, and those it is given from then on.
// The error is SetSettings': what h holds is then in effect only once settings are taken.
func (f *Frontend) Hold(h *Held, dns, policy map[string]any) error {
	m := f.module
	if m == nil {
		f.held = h
		return h.SetSettings(dns, policy)
	}
	m.publishMu.Lock()
	m.held = h
	m.publishMu.Unlock()
	err := f.SetSettings(dns, policy)
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, end := range h.ends {
		m.controlAfter(name, end, time.Until(end))
	}
	return err
}

// Control runs one control command as Frontend.Control does, with the dns and policy/dnsbl projections Core holds, while no
// decider serves: h holds it for the next one.
func (h *Held) Control(dns, policy map[string]any, command ...string) (bool, string, error) {
	f, err := h.unserved(dns, policy)
	if err != nil {
		return false, "", err
	}
	return f.Control(command...)
}

// SetSettings has h take the projections Core holds now while no decider serves: what they change of it (putOn) is gone.
func (h *Held) SetSettings(dns, policy map[string]any) error {
	_, err := h.unserved(dns, policy)
	return err
}

// Bypassed is the bypass list that a decider which takes h with those settings serves: a timed bypass that ran out is not in it.
func (h *Held) Bypassed(dns, policy map[string]any) ([]netip.Prefix, error) {
	f, err := h.unserved(dns, policy)
	if err != nil {
		return nil, err
	}
	return f.Bypass().List, nil
}

// unserved is a decider over h with those settings and no lists, which answers no query: it opens nothing and starts no timer.
func (h *Held) unserved(dns, policy map[string]any) (*Frontend, error) {
	m := &pfbUnbound{held: h, regexRuntime: newRegexRuntime(), decisionDB: newLruCache[*decision](1), afterFunc: func(time.Duration, func()) {}}
	m.sqlite3DnsblCon.Store(true) // taken as open, so that no command opens it
	set, tables, err := m.settingsFromProjections(dns, policy, "")
	if err != nil {
		return nil, err
	}
	tables.settings, tables.gpConfigured = set, tables.gpListDB
	m.rebuildAndSwap(func() (*snapshot, error) { return tables, nil })
	return &Frontend{module: m}, nil
}
