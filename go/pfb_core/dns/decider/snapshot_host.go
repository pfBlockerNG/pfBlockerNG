// The decider in Core (issue #4303, slice B-c): its DNSBL data is the snapshot file the Update worker writes, loaded at open and
// again when an Update is done; its settings are Core's dns and policy/dnsbl projections; the temporary unlocks Core holds are
// merged in on top. The loaded file is the base; the settings and the unlocks are an overlay; each load, settings change or
// unlock change composes one new generation from the two and swaps it in whole (rebuildAndSwap). A load that fails keeps the
// generation served; at open it leaves the DNSBL off and reported degraded.
//
// A settings change applies what lives outside the snapshot (the decision cache's size, the client
// metrics authority, the GeoIP reader) as a restart would, and, like a restart, keeps what control commands hold (Held).
// A setting the build reads or records (the PSL policies and private switches, TLD Wildcard, TLD Allow, IDN Blocking,
// CNAME Validation, regexCap) takes effect only through the next Update's snapshot; the page that saves one marks it pending and
// starts no Update (issues #4706, #4806, #4828). What the snapshot file leaves to the settings (the Group Policy bypass) is
// composed from them at each settings change; Core hands them in as the last Update had them, so a saved one waits too (issue #6100).
package decider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"slices"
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
	mu           sync.Mutex
	path         string    // the snapshot file
	base         *snapshot // the last file that loaded; an empty one, its dnsblUnbuilt set, until one does
	set          *pfbSettings
	tables       *snapshot      // the settings' Group Policy tables
	unlocks      []dnsbl.Unlock // the temporary unlocks and locks Core holds; the domain and the kind alone are read
	logf         func(format string, args ...any)
	verifyCancel context.CancelFunc
}

// setBase replaces o.base with next and releases the previous base's mmap backing; caller holds o.mu.
func (o *overlay) setBase(next *snapshot) {
	old := o.base
	o.base = next
	if old != nil && old != next {
		old.backing.release()
	}
}

// startVerify runs background XXH3-128 verification of backing (reading b.file) and falls back to .previous or SERVFAIL if it fails.
// Keeps path.loading in place until verification succeeds (or is cancelled by clean shutdown/reload) so a crash during
// verification is counted on restart. Caller holds o.mu.
func (m *pfbUnbound) startVerify(o *overlay, backing *snapshotBacking) {
	if o.verifyCancel != nil {
		o.verifyCancel()
		o.verifyCancel = nil
	}
	if backing == nil || m.retired.Load() {
		return
	}
	backing.retain()
	ctx, cancel := context.WithCancel(context.Background())
	o.verifyCancel = cancel
	m.verifyWG.Add(1)
	go func() {
		defer m.verifyWG.Done()
		defer backing.release()
		err := backing.verifyDigest(ctx)
		if err == nil {
			backing.verified.Store(true)
			clearLoadingMark(backing.path)
			return
		}
		if ctx.Err() != nil {
			return
		}
		m.leaveFaultySnapshot(backing, err)
	}()
}

// leaveFaultySnapshot abandons a mapped snapshot whose background digest failed or whose page faulted (SIGBUS),
// marks it unusable across restarts, and falls back to .previous (verified via the same file-read path) or SERVFAIL.
func (m *pfbUnbound) leaveFaultySnapshot(backing *snapshotBacking, cause error) {
	o := &m.overlay
	o.mu.Lock()
	defer o.mu.Unlock()
	if m.retired.Load() || o.base == nil || o.base.backing != backing {
		return
	}
	if o.verifyCancel != nil {
		o.verifyCancel()
		o.verifyCancel = nil
	}
	markSnapshotUnusable(backing, cause)
	wasPrevious := o.base.stale != nil
	m.pfbPyStatusOpen("dnsbl", o.path, "parse", cause.Error())
	var first, second string
	if !wasPrevious {
		prevPath := o.path + previousSuffix
		before, perr := loadCounted(prevPath)
		if perr == nil && before.backing != nil {
			if verr := before.backing.verifyDigest(context.Background()); verr != nil {
				markSnapshotUnusable(before.backing, verr)
				before.backing.release()
				before, perr = nil, verr
			} else {
				before.backing.verified.Store(true)
				clearLoadingMark(prevPath)
			}
		}
		if perr == nil {
			before.stale = snapshotPrevious.With(cause.Error())
			o.setBase(before)
			m.swap(o, true)
			m.snapshotServed.Store(false)
			o.logf("%s", before.stale.Message)
			return
		}
		first, second = cause.Error(), perr.Error()
	} else {
		first, second = o.base.stale.Message, cause.Error()
	}
	empty := newSnapshot()
	empty.safeSearchDB = nil
	defaults := newModuleSettings("")
	empty.recordSettings(&defaults)
	empty.refuse = true
	empty.dnsblUnbuilt = snapshotUnusable.With(first, second)
	o.setBase(empty)
	m.swap(o, true)
	m.snapshotServed.Store(false)
	o.logf("%s", empty.dnsblUnbuilt.Message)
}

// compose is the generation of base under the overlay's settings, unlocks and locks: base's tables shared, whiteDB copied only to
// widen it with the unlocks, keyed as whitelist entries are (ADR-06); the locks go to lockDB. The settings base records
// (recordSettings) are served as it was built with them. With
// carry (a load or an unlock, not a settings change) the generation keeps what control commands changed at runtime: the live
// settings, and the Group Policy tables rebuildAndSwap carries, as a reload did.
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
	unlocked := func(white map[string]whiteEntry) map[string]whiteEntry {
		if len(unlocks) == 0 {
			return white
		}
		white = maps.Clone(white)
		for domain, entry := range dnsblNormaliseWhitelist(unlocks, rejectTally{}, "user-unlock") {
			whiteAdd(white, domain, entry)
		}
		return white
	}
	next.whiteDB, next.ownWhiteDB = unlocked(o.base.whiteDB), o.base.whiteDB
	set := *o.set
	if live := m.snapshot.Load(); carry && live != nil {
		set = *live.settings
	}
	next.builtSettings(&set)
	if set.tldAllow && len(set.tldAllowList) > 0 || set.idnMode != IdnModeOff {
		set.pythonBlacklist = true // neither needs a blocklist, TLD Allow only a TLD selection; a held "disable" still wins (Held.putOn)
	}
	next.settings, next.carryRuntime, next.freshSafeSearch = &set, carry, true
	next.gpListDB, next.gpNetDB, next.gpConfigured = o.tables.gpListDB, o.tables.gpNetDB, o.tables.gpListDB
	set.noAAAADB = len(next.noAAAADB) > 0
	// rebuildAndSwap turns blocking on for the first rules, which is too late for their groups' epochs.
	m.finishSnapshot(&next, &set, m.dnsblStatsWanted(&set) || next.hasRules() || len(next.layers) > 0)
	if len(next.layers) > 0 {
		next.layers = make(map[string]*snapshot, len(o.base.layers))
		for id, base := range o.base.layers {
			if base == nil {
				next.layers[id] = nil
				continue
			}
			l, set := *base, set
			l.gen, l.lockDB, l.whiteDB = next.gen, next.lockDB, unlocked(base.whiteDB)
			l.builtSettings(&set)
			set.noAAAADB, set.safeSearchDB = len(l.noAAAADB) > 0, len(l.safeSearchDB) > 0
			l.settings = &set
			l.useSettings(&set)
			next.layers[id] = &l
			next.counts += l.entries() // the status counts the entries of every policy
		}
	}
	return &next
}

// builtSettings puts the settings that s was built with in set.
func (s *snapshot) builtSettings(set *pfbSettings) {
	tld, idn := s.tldAllowBuilt, s.idnCnameBuilt
	set.tldAllow, set.tldAllowList, set.pslAllowPrivate = tld.On, tld.TLDs, tld.AllowPrivate
	set.idnMode, set.pythonIdnBlockMalicious, set.pythonIdnEscalateSuspicious = idn.IDN, idn.BlockMalicious, idn.EscalateSuspicious
	set.pythonCname = idn.Cname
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
	s, err := loadCounted(o.path)
	if err != nil {
		m.pfbPyStatusOpen("dnsbl", o.path, "parse", err.Error())
		o.logf("DNSBL snapshot not loaded, keeping the generation served: %v", err)
		return err
	}
	m.pfbPyStatusClose("dnsbl", o.path, "parse")
	o.logf("DNSBL snapshot loaded from %s", o.path)
	o.setBase(s)
	return nil
}

// Reload loads the snapshot file again (Core calls it when an Update is done) and serves it with unlocks, the temporary
// unlocks and locks Core holds now. A file that is missing, damaged or of another version keeps the base served, with unlocks
// all the same (an ended lock does not outlive a failed load, issue #1508): the error says why. With no base served yet it does what a start does
// (openBase). A decider without the module
// has nothing to load.
func (f *Frontend) Reload(unlocks []dnsbl.Unlock) error {
	m := f.module
	if m == nil {
		return nil
	}
	o := &m.overlay
	o.mu.Lock()
	defer o.mu.Unlock()
	if m.retired.Load() {
		m.snapshotServed.Store(false)
		return errors.New("the decider is closing")
	}
	if o.verifyCancel != nil {
		o.verifyCancel()
		o.verifyCancel = nil
		if o.base != nil && o.base.backing != nil {
			clearLoadingMark(o.base.backing.path)
		}
	}
	runtime.GC() // the last load's garbage goes before this one holds a second generation beside the one served
	load := m.loadBase
	if o.base.dnsblUnbuilt != nil {
		load = m.openBase // there is no base to keep (issue #4986)
	}
	err := load(o)
	o.unlocks = unlocks
	swapped := m.swap(o, true)
	if !swapped {
		m.snapshotServed.Store(false)
		if o.base != nil && o.base.backing != nil {
			clearLoadingMark(o.base.backing.path)
			o.base.backing.release()
			o.base.backing = nil
		}
		return errors.New("the decider is closing")
	}
	m.snapshotServed.Store(err == nil && o.base.stale == nil)
	if o.base != nil && o.base.backing != nil && !o.base.backing.verified.Load() {
		m.startVerify(o, o.base.backing)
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
		m.settingsFailure.Store(settingsUnread.With(err.Error()))
		return fmt.Errorf("the DNSBL settings: %w", err)
	}
	m.settingsFailure.Store(nil)
	m.applyOptOuts(set)
	if !m.sqlite3ResolverCon.Load() {
		if m.validateDbWithRecovery(dbResolver) {
			m.sqlite3ResolverCon.Store(true)
			m.resolverDbFailure.Store(nil)
		} else {
			m.dbOpenFailed(&m.resolverDbFailure, ResolverStatsFile)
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
// (feed and user, block and allow, ADR-07; of the Group Policies those they block by, see regexes), the per-entry reject tally of its build, and the
// status ledger's open entries.
type DNSBLStatus struct {
	Entries int           `json:"entries"`
	Regex   int           `json:"regex"`
	Rejects []RejectRow   `json:"rejects"`
	Ledger  []LedgerEntry `json:"ledger"`
	// SnapshotServed is whether the latest load of the snapshot file, at Open or by Reload, is served (GetDNSStatus's snapshot, #4850).
	SnapshotServed bool `json:"-"`
	// Problem is why what is served is not what the last Update built: the previous snapshot, or SERVFAIL for clients (#4986); "" when it is.
	Problem string `json:"-"`
	// Clients is who the Group Policies of the snapshot served apply to (Policies.Clients); nil without any.
	Clients []byte `json:"-"`
}

// ErrNoModule is a decider booted without the DNSBL module: it has no DNSBL to report or control.
var ErrNoModule = errors.New("pfB-DNS serves without the DNSBL module")

// Bypass is who a bypass of the live generation applies to (#5744): the clients of one of Policies, which have Bypass All, by the Group Policies
// in Clients (Policies.Clients), and those in List. A policy before the one with Bypass All still decides.
type Bypass struct {
	Clients  []byte
	Policies []string
	List     []netip.Prefix
}

// Bypass is the live generation's; the zero value for a decider without the module.
func (f *Frontend) Bypass() (b Bypass) {
	if f.module == nil {
		return b
	}
	s := f.module.snapshot.Load()
	b.Clients = s.clients
	for id, l := range s.layers {
		if l == nil {
			b.Policies = append(b.Policies, id)
		}
	}
	if s.settings.gpListDB {
		b.List = slices.Clone(s.gpNetDB)
		for ip := range s.gpListDB {
			if a, err := netip.ParseAddr(ip); err == nil {
				b.List = append(b.List, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			}
		}
	}
	return b
}

// DNSBL is what the live generation holds; nil for a decider without the module.
func (f *Frontend) DNSBL() *DNSBLStatus {
	m := f.module
	if m == nil {
		return nil
	}
	s := m.snapshot.Load()
	return &DNSBLStatus{Entries: s.counts, Regex: s.regexCount, Rejects: rejectRows(s.rejects), Ledger: m.pfbPyStatusEntries(),
		SnapshotServed: m.snapshotServed.Load(), Problem: s.problem(), Clients: s.clients}
}
