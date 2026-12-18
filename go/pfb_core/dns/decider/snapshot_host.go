// The decider in Core (issue #4303, slice B-c): its DNSBL data is the snapshot file the Update worker writes, loaded at open and
// again when an Update is done; its settings are Core's dns and policy/dnsbl projections; the temporary unlocks Core holds are
// merged in on top. The loaded file is the base; the settings and the unlocks are an overlay; each load, settings change or
// unlock change composes one new generation from the two and swaps it in whole (rebuildAndSwap). A load that fails keeps the
// generation served; at open it leaves the DNSBL off and reported degraded.
//
// A settings change applies what lives outside the snapshot (the decision cache's size, the client
// metrics authority, the GeoIP reader) as a restart would, and, like a restart, keeps what control commands hold (Held).
// A setting the build reads or records (Regex List, the PSL policies and private switches, TLD Wildcard, TLD Allow, IDN Blocking,
// CNAME Validation, regexCap) takes effect only through the next Update's snapshot; the page that saves one marks it pending and
// starts no Update (issues #4706, #4806, #4828). What the snapshot file leaves to the settings (noAAAA, the Group Policy bypass) is
// composed from them at each settings change.
package decider

import (
	"errors"
	"fmt"
	"maps"
	"runtime"
	"strings"
	"sync"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// TotalRAM is the box's physical RAM, as the RAM gate reads it; false when it is unknown.
func TotalRAM() (uint64, bool) { return totalPhysicalRAM() }

// loadSnapshot reads a snapshot file; a test's seam.
var loadSnapshot = loadSnapshotFile

// overlay is what the module composes each generation from: the loaded base and what Core gives on top of it. Only compose
// touches it, under mu.
type overlay struct {
	mu      sync.Mutex
	path    string    // the snapshot file
	base    *snapshot // the last file that loaded; an empty one, its dnsblUnbuilt set, until one does
	set     *pfbSettings
	tables  *snapshot      // the settings' noAAAA and Group Policy tables
	unlocks []dnsbl.Unlock // the temporary unlocks and locks Core holds; the domain and the kind alone are read
	logf    func(format string, args ...any)
}

// settingsFromProjections is the settings and the settings' tables (user regex, noAAAA, Group Policy bypass) the dns and
// policy/dnsbl projections give, read as init reads them, with the statistics databases in statsDir.
func (m *pfbUnbound) settingsFromProjections(dns, policy map[string]any, statsDir string) (*pfbSettings, *snapshot, error) {
	text, err := settingsIni(dns, policy)
	if err != nil {
		return nil, nil, err
	}
	config := newConfigParser()
	if err := config.readString(string(text), "settings"); err != nil {
		return nil, nil, err
	}
	set, tables := newModuleSettings(statsDir), newSnapshot()
	if err := m.loadIniSettings(config, &set, tables); err != nil {
		return nil, nil, err
	}
	return &set, tables, nil
}

// compose is the generation of base under the overlay's settings, unlocks and locks: base's tables shared, whiteDB copied only to
// widen it with the unlocks, keyed as whitelist entries are (ADR-06); the locks go to lockDB. The settings base records
// (recordSettings) are served as it was built with them, and those it lacks as the overlay has them. With
// carry (a load or an unlock, not a settings change) the generation keeps what control commands changed at runtime: the live
// settings, and the noAAAA and Group Policy tables rebuildAndSwap carries, as a reload did.
func (m *pfbUnbound) compose(o *overlay, carry bool) *snapshot {
	next := *o.base
	next.gen = snapshotGen.Add(1)
	var unlocks []string
	next.lockDB = map[string]bool{}
	locked := false
	for _, u := range o.unlocks {
		if !u.Lock {
			unlocks = append(unlocks, u.Domain)
		}
		if domain, _ := normaliseVerdict(u.Domain, false); domain != "" { // keyed as a query name is
			next.lockDB[domain], locked = u.Lock, locked || u.Lock
		}
	}
	if !locked {
		next.lockDB = nil
	}
	if len(unlocks) > 0 {
		next.whiteDB = maps.Clone(o.base.whiteDB)
		for domain, entry := range dnsblNormaliseWhitelist(unlocks, rejectTally{}, "user-unlock") {
			if existing, found := next.whiteDB[domain]; found {
				entry = whiteWidenEntry(existing, entry)
			}
			next.whiteDB[domain] = entry
		}
	}
	set := *o.set
	if live := m.snapshot.Load(); carry && live != nil {
		set = *live.settings
	}
	next.recordSettings(o.set)
	tld, idn := next.tldAllowBuilt, next.idnCnameBuilt
	set.tldAllow, set.tldAllowList, set.pslAllowPrivate = tld.On, tld.TLDs, tld.AllowPrivate
	set.idnMode, set.pythonIdnBlockMalicious, set.pythonIdnEscalateSuspicious = idn.IDN, idn.BlockMalicious, idn.EscalateSuspicious
	set.pythonCname = idn.Cname
	if tld.On && len(tld.TLDs) > 0 || idn.IDN != IdnModeOff {
		set.pythonBlacklist = true // neither needs a blocklist, TLD Allow only a TLD selection; a held "disable" still wins (Held.putOn)
	}
	next.settings, next.carryRuntime, next.freshSafeSearch = &set, carry, true
	next.noAAAADB, next.gpListDB, next.gpNetDB, next.gpConfigured = o.tables.noAAAADB, o.tables.gpListDB, o.tables.gpNetDB, o.tables.gpListDB
	m.finishSnapshot(&next, &set, m.dnsblStatsWanted(&set))
	return &next
}

// LockCovers reports, for each unlock domain, whether one of locks covers it as compose keys them (issue #1508): the lock's
// domain is the unlock's or lies above it, so the whitelist alone would leave the unlock's names blocked.
func LockCovers(locks []string) func(domain string) bool {
	keys := make(map[string]bool, len(locks))
	for _, l := range locks {
		if k, _ := normaliseVerdict(l, false); k != "" {
			keys[k] = true
		}
	}
	return func(domain string) bool {
		for k, _ := normaliseVerdict(domain, false); k != ""; {
			if keys[k] {
				return true
			}
			dot := strings.IndexByte(k, '.')
			if dot < 0 {
				return false
			}
			k = k[dot+1:]
		}
		return false
	}
}

// WhitelistCovers reports, for each unlock domain, whether whitelist alone allows every name the unlock allows once compose
// merges it (issue #1508): the unlock's normalised domain is a whitelist entry (a wildcard one for a wildcard unlock), or lies
// under a wildcard one.
func WhitelistCovers(whitelist []string) func(domain string) bool {
	white := dnsblNormaliseWhitelist(whitelist, nil, "")
	return func(domain string) bool {
		for name, unlock := range dnsblNormaliseWhitelist([]string{domain}, nil, "") {
			for k := name; ; {
				if entry, ok := white[k]; ok && ((k == name && !whiteEntryWildcard(unlock)) || whiteEntryWildcard(entry)) {
					return true
				}
				dot := strings.IndexByte(k, '.')
				if dot < 0 {
					return false
				}
				k = k[dot+1:]
			}
		}
		return false
	}
}

// swap composes (compose) and swaps in one generation; the caller holds o.mu. A swap the module refuses (it is closing)
// changes nothing.
func (m *pfbUnbound) swap(o *overlay, carry bool) bool {
	return m.rebuildAndSwap(func() (*snapshot, error) { return m.compose(o, carry), nil })
}

// loadBase reads o.path into o.base. A file that does not load leaves o.base as it is, and the log and the status ledger say
// why.
func (m *pfbUnbound) loadBase(o *overlay) error {
	s, err := loadSnapshot(o.path)
	if err != nil {
		m.pfbPyStatusOpen("dnsbl", o.path, "parse", err.Error())
		o.logf("DNSBL snapshot not loaded, keeping the generation served: %v", err)
		return err
	}
	m.pfbPyStatusClose("dnsbl", o.path, "parse")
	o.logf("DNSBL snapshot loaded from %s", o.path)
	o.base = s
	return nil
}

// Reload loads the snapshot file again (Core calls it when an Update is done) and serves it with unlocks, the temporary
// unlocks and locks Core holds now. A file that is missing, damaged or of another version keeps the base served, with unlocks
// all the same (an ended lock does not outlive a failed load, issue #1508): the error says why. A decider without the module
// has nothing to load.
func (f *Frontend) Reload(unlocks []dnsbl.Unlock) error {
	m := f.module
	if m == nil {
		return nil
	}
	o := &m.overlay
	o.mu.Lock()
	defer o.mu.Unlock()
	runtime.GC() // the last load's garbage goes before this one holds a second generation beside the one served
	err := m.loadBase(o)
	o.unlocks = unlocks
	swapped := m.swap(o, true)
	m.snapshotServed.Store(err == nil && swapped)
	if !swapped {
		return errors.New("the decider is closing")
	}
	return err
}

// SetUnlocks serves the temporary unlocks and locks Core holds now, the whole set, as a new generation of the base loaded.
func (f *Frontend) SetUnlocks(unlocks []dnsbl.Unlock) {
	m := f.module
	if m == nil {
		return
	}
	o := &m.overlay
	o.mu.Lock()
	defer o.mu.Unlock()
	o.unlocks = unlocks
	m.swap(o, true)
}

// SetSettings serves the dns and policy/dnsbl projections Core holds now as a new generation, and applies what they change
// outside it. Projections that do not read keep the settings served: the error says why.
func (f *Frontend) SetSettings(dns, policy map[string]any) error {
	m := f.module
	if m == nil {
		if f.held == nil {
			return nil
		}
		return f.held.SetSettings(dns, policy)
	}
	o := &m.overlay
	o.mu.Lock()
	defer o.mu.Unlock()
	set, tables, err := m.settingsFromProjections(dns, policy, m.statsDir)
	if err != nil {
		m.iniFailure.set("Failed to read the DNSBL settings: " + err.Error())
		return fmt.Errorf("the DNSBL settings: %w", err)
	}
	m.iniFailure.clear()
	m.applyOptOuts(set)
	if !m.sqlite3ResolverCon.Load() {
		if m.validateDbWithRecovery(dbResolver) {
			m.sqlite3ResolverCon.Store(true)
			m.resolverDbFailure.clear()
		} else {
			m.dbOpenFailed(&m.resolverDbFailure, "Failed to open pfb_py_resolver.sqlite database")
		}
	}
	set.pythonMaxmind = m.maxmindFor(set.pythonReply)
	prev := m.snapshot.Load().settings
	o.set, o.tables = set, tables
	if m.swap(o, false) {
		m.applyLiveSettings(prev)
	}
	return nil
}

// applyOptOuts turns client metrics off as soon as new settings turn them off, ahead of the swap that applies the rest.
func (m *pfbUnbound) applyOptOuts(set *pfbSettings) {
	m.settingsMu.Lock()
	defer m.settingsMu.Unlock()
	if m.retired.Load() {
		return
	}
	if !set.metricsClientIp {
		m.dbCapturePrivacyEpochsFor(false)
	}
}

// applyLiveSettings applies what a settings swap changes outside the snapshot, from the live settings that replaced prev;
// nothing once the module is closing.
func (m *pfbUnbound) applyLiveSettings(prev *pfbSettings) {
	m.settingsMu.Lock()
	defer m.settingsMu.Unlock()
	if m.retired.Load() {
		return
	}
	set := m.snapshot.Load().settings
	m.decisionDB.resize(intOf(set.decisiondbMax))
	// Captured again on each settings swap, as a start captures it: each open database grants what it holds now, one an
	// opt-out dropped or one this swap opened included.
	m.dbCapturePrivacyEpochsFor(set.metricsClientIp)
	if set.pythonControlLegacy && !prev.pythonControlLegacy {
		warnIfLegacyControlEnabled(true)
	}
}

// DNSBLStatus is what the serving decider loaded (#4459): the entry total (dataDB and zoneDB, ADR-06), the regex patterns admitted
// (feed and user, block and allow; ADR-07), the per-entry reject tally of its build, and the status ledger's open entries.
type DNSBLStatus struct {
	Entries int           `json:"entries"`
	Regex   int           `json:"regex"`
	Rejects []RejectRow   `json:"rejects"`
	Ledger  []LedgerEntry `json:"ledger"`
	// SnapshotServed is whether the latest load of the snapshot file, at Open or by Reload, is served (GetDNSStatus's snapshot, #4850).
	SnapshotServed bool `json:"-"`
}

// ErrNoModule is a decider booted without the DNSBL module: it has no DNSBL to report or control.
var ErrNoModule = errors.New("pfB-DNS serves without the DNSBL module")

// DNSBL is what the live generation holds; nil for a decider without the module.
func (f *Frontend) DNSBL() *DNSBLStatus {
	m := f.module
	if m == nil {
		return nil
	}
	s := m.snapshot.Load()
	return &DNSBLStatus{Entries: s.counts, Regex: s.regexCount, Rejects: rejectRows(s.rejects), Ledger: m.pfbPyStatusEntries(),
		SnapshotServed: m.snapshotServed.Load()}
}
