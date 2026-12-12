package decider

import (
	"maps"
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
// held the IP then. The list wins over the command once that changes.
type heldBypass struct{ on, configured bool }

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

// setBypass holds b for ip in place of any earlier command for it, whose timer ends nothing any more.
func (h *Held) setBypass(ip string, b heldBypass) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drop(ip)
	if h.bypass == nil {
		h.bypass = map[string]heldBypass{}
	}
	h.bypass[ip] = b
}

// drop holds nothing for ip; the caller holds mu.
func (h *Held) drop(ip string) {
	delete(h.bypass, ip)
	delete(h.ends, bypassTimer+ip)
}

// endSleep ends the disable whose timer ends at end; false when that timer no longer runs.
func (h *Held) endSleep(end time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.ends[sleepTimer].Equal(end) {
		return false
	}
	h.disabled = false
	delete(h.ends, sleepTimer)
	return true
}

// endBypass ends the bypass of ip whose timer ends at end; false when that timer no longer runs.
func (h *Held) endBypass(ip string, end time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.ends[bypassTimer+ip].Equal(end) {
		return false
	}
	h.drop(ip)
	return true
}

// putOn puts what is held on next, about to be published with settings set. DNSBL Control off in set clears all that is held, and
// an IP that the settings' list has taken in or dropped since its command is left to that list.
func (h *Held) putOn(next *snapshot, set *pfbSettings) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !set.pythonControl {
		h.disabled, h.bypass, h.ends = false, nil, nil
		return
	}
	if h.disabled {
		set.pythonBlacklist = false
	}
	if len(h.bypass) == 0 {
		return
	}
	set.gpListDB = true
	next.gpListDB = maps.Clone(next.gpListDB)
	for ip, b := range h.bypass {
		switch _, configured := next.gpConfigured[ip]; {
		case configured != b.configured:
			h.drop(ip)
		case b.on:
			next.gpListDB[ip] = 0
		default:
			delete(next.gpListDB, ip)
		}
	}
}

// expire ends what ran out while no decider's timer could.
func (h *Held) expire() {
	now := time.Now()
	h.mu.Lock()
	ends := maps.Clone(h.ends)
	h.mu.Unlock()
	for name, end := range ends {
		if end.After(now) {
			continue
		}
		if ip, bypass := strings.CutPrefix(name, bypassTimer); bypass {
			h.endBypass(ip, end)
		} else {
			h.endSleep(end)
		}
	}
}

// Hold has the decider take h as its control state, and dns and policy as SetSettings does: once it returns, what h holds under
// them is in effect, each timed command until the end it was given, and the decider's own commands are held in h. A decider
// without the module has nothing to control.
func (f *Frontend) Hold(h *Held, dns, policy map[string]any) {
	m := f.module
	if m == nil {
		return
	}
	h.expire()
	m.publishMu.Lock()
	m.held = h
	m.publishMu.Unlock()
	if f.SetSettings(dns, policy) != nil { // reported degraded: the settings it booted with stay
		m.overlay.mu.Lock()
		m.swap(&m.overlay, false)
		m.overlay.mu.Unlock()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, end := range h.ends {
		m.controlAfter(name, end, time.Until(end))
	}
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

// unserved is a decider over h with those settings and no lists, which answers no query: it opens nothing and starts no timer.
func (h *Held) unserved(dns, policy map[string]any) (*Frontend, error) {
	m := &pfbUnbound{held: h, regexRuntime: newRegexRuntime(), decisionDB: newLruCache[*decision](1), afterFunc: func(time.Duration, func()) {}}
	m.sqlite3DnsblCon.Store(true) // taken as open, so that no command opens it
	set, tables, err := m.settingsFromProjections(dns, policy, "")
	if err != nil {
		return nil, err
	}
	h.expire()
	tables.settings, tables.gpConfigured = set, tables.gpListDB
	m.rebuildAndSwap(func() (*snapshot, error) { return tables, nil })
	return &Frontend{module: m}, nil
}
