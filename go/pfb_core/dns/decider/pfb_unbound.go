// Go translation of src/usr/local/pkg/pfblockerng/pfb_unbound.py, the Unbound Python module: the settings
// init_standard reads (here from Core's projections: settings_projections.go) and the loaders it runs (the Group Policy
// bypass list, SafeSearch, the manifest build), rebuild_and_swap, the loaders' helpers, and operate().
//
// pfb_unbound.py keeps its state in module globals (pfb, rcodeDB, the DBs); pfbUnbound holds it so two booted
// modules never share any. The only files it keeps are its statistics databases, in statsDir. The decision data (the DBs, the
// settings a decision reads) lives in the one snapshot the module publishes, not in module fields: see pfbUnbound.snapshot.
//
// Not translated, because the decider does not need them: the module fingerprint (the code record it feeds is replaced by
// the gateway's executable SHA-256 record, #3791) and the retired-cache sweep (pfb_py_cache.sqlite*: nothing reads or
// writes it any more). The stderr redirect is translated (pfb_unbound_stderr.go: what the module writes to sys.stderr is
// py_error.log rows). The live update (the reload watcher, its RAM gate, its applied marker and the reload builder) is in
// pfb_unbound_reload.go, the DNSBL control surface
// (pfb_apply_control_command, its timers and the control watcher) in pfb_unbound_control.go, and the log rows, their files and the GeoIP reader in
// pfb_unbound_log.go, pfb_unbound_logfile.go and pfb_unbound_geoip.go. deinit (pfbUnbound.deinit) stops what init
// started, bounded as Python's joins are.
package decider

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
)

const DNSBL_NODATA_SOA_RDATA = "pfb.invalid. nobody.invalid. 1 3600 1200 604800 3600"

const REGEX_WARN_MS_DEFAULT = 10.0

const (
	IDN_MODE_OFF        = "off"
	IDN_MODE_ALL        = "on"
	IDN_MODE_CONFUSABLE = "confusable"
)

// IdnMode is the IDN-feature mode, backed by its canonical token; All reuses the legacy 'on'.
type IdnMode string

const (
	IdnModeAll        IdnMode = IDN_MODE_ALL
	IdnModeConfusable IdnMode = IDN_MODE_CONFUSABLE
	IdnModeOff        IdnMode = IDN_MODE_OFF
)

// pfbSettings is the pfb dict init_standard fills: the settings a decision reads, the DNSBL files, the toggles.
// important_rules is the snapshot's own importantRules, and group_policy and the thread flags are set only by code that
// is not translated yet, so they are not here. The sqlite flags are pfbUnbound's own (pfb_unbound_sqlite.go).
type pfbSettings struct {
	metricsClientIp             bool
	pythonEnable                bool
	pythonReply                 bool
	pythonTldWildcard           bool
	idnMode                     IdnMode
	pythonIdnBlockMalicious     bool
	pythonIdnEscalateSuspicious bool
	decisiondbMax               int64
	tldAllow                    bool
	tldAllowList                []string
	pslIncludePrivate           bool
	pslAllowPrivate             bool
	pslFeedPrivatePolicy        string
	pslFeedIcannPolicy          string
	pythonMaxmind               bool
	pythonCname                 bool
	pythonControl               bool
	pythonControlLegacy         bool
	regexCap                    bool
	pythonBlacklist             bool
	dnsblDisabled               bool // DNSBL Control's disable: no layer blocks, where pythonBlacklist is Baseline's alone

	// The "<x>DB loaded" flags a loader sets and operate() reads. dataDB, zoneDB, whiteDB, regexDB and allowRegexDB
	// have flags in Python too, but nothing reads them: evaluate_domain's gates come from the snapshot (its own
	// dicts; ADR-10), so they are not here.
	gpListDB     bool
	noAAAADB     bool
	safeSearchDB bool

	pfbPyDnsbl    string
	pfbPyResolver string
}

type pfbUnbound struct {
	pfb     pfbSettings
	rcodeDB map[int]string

	// snapshot is the live matcher snapshot, every piece of decision data in one immutable value. publishSnapshot
	// is the only place it is bound; a query acquires a ref under snapRefMu (acquireSnapshot) so an mmap backing is
	// never unmapped while a query holds qstate.snap.
	snapshot  atomic.Pointer[snapshot]
	snapRefMu sync.RWMutex
	verifyWG  sync.WaitGroup
	// decisionDB is the unified per-name LRU query memo, each entry stamped with the snapshot generation that
	// produced it.
	decisionDB *lruCache[*decision]
	// regexRuntime is what the regex scans keep in module globals in Python (the slow-match warning set, the prefilter
	// slots); evaluateConfig passes it through.
	regexRuntime *regexRuntime

	// readFile reads a loader's file; Python's tests fail open() to reach a loader's failure arm, a test fails this.
	readFile func(name string) ([]byte, error)
	// statusMu is _pfb_py_status_lock, which guards ledger; statusClock is pfb_py_status_open's clock_fn (nil: the real clock).
	statusMu    sync.Mutex
	statusClock func() int64
	ledger      []LedgerEntry // the status ledger GetDNSStatus reports (#4459): the open entries

	// publishMu serializes the publishers of snapshot: rebuildAndSwap, a control command and a control timer's expiry.
	// Each loads the live snapshot, derives the next from it and stores it, so two of them at once would lose a write.
	publishMu sync.Mutex
	// retired is set by deinit under publishMu, and by the module-less reply log's close, which has no publishers and sets it
	// without the lock: from then on nothing is published (a snapshot, an applied marker, the counts, the status ledger), no
	// log row is written and the stats database is not opened, so that a reload or a control record that outlives the
	// bounded stop of its watcher cannot act on a closed module when it ends. The snapshot publishers read it under
	// publishMu, so that a swap is either stored before deinit or refused; the file writers read it without a lock. The
	// module's error lines (pyStderr) are not retired: they still reach py_error.log until deinit restores sys.stderr.
	retired atomic.Bool
	// afterFunc starts a control timer (time.AfterFunc's shape; nil is the real one). A test replaces it to fire the
	// expiry by hand; it must not run f before it returns, as the caller holds publishMu.
	afterFunc func(delay time.Duration, f func())
	// controlTimers is the control timers started, by name, for deinit to stop: one left running would keep the module and its
	// lists in memory. Under publishMu.
	controlTimers map[string]*time.Timer
	// held is what control commands set and their running timers (Python: threading.enumerate()): the module's own until Hold
	// gives it Core's. Set and read under publishMu.
	held *Held
	// policiesOf is Options.PoliciesOf.
	policiesOf func(clients []byte, client netip.Addr) []string
	published  func() // Options.Published
	trace      *Trace // what a trace's module writes down (Frontend.Trace); nil in one that answers clients

	// statsDir is the folder of the statistics databases (Core's, #4449); maxmindDB the GeoIP country database DNS Reply Logging reads ("": none).
	statsDir, maxmindDB string
	// overlay is what each generation is composed from (snapshot_host.go).
	overlay        overlay
	snapshotServed atomic.Bool // DNSBLStatus.SnapshotServed

	// logs is the log writer (pfb["log_listener"]), nil when none runs: rows are then appended directly. logDir is the
	// directory it writes. logSink, when set, takes every row instead (Python's tests replace pfb_log).
	logs     *logPipeline
	logsMu   sync.RWMutex // guards logs: a query that outlives Close reads it while deinit stops the writer
	logDir   string
	logSink  func(name, line string)
	rows     func(line string, columns []string) // Options.Rows
	rowsOnly bool                                // Options.RowsOnly
	// clock is the time source of the rows' timestamp, the cache TTL and the GeoIP failure line's floor; nil is the local time.
	clock func() time.Time
	// geoIPFloor holds the failure line of a GeoIP lookup, which each distinct answer can bring about, to one per
	// SILENCE_LOG_INTERVAL (logFloor).
	geoIPFloor logFloor
	// maxmind is maxmindReader, nil when python_maxmind is off.
	maxmind   *maxminddb.Reader
	maxmindMu sync.RWMutex // guards maxmind and maxmindFile: a lookup holds it for reading, closing the reader takes it for writing
	// maxmindFile is the file maxmind was opened from; maxmindCheck holds the look for a newer one to one per SILENCE_LOG_INTERVAL.
	maxmindFile  os.FileInfo
	maxmindCheck logFloor
	// dnsblLast is _dnsbl_last_event, the previous block, which a repeat of marks its row a duplicate.
	dnsblLastMu sync.Mutex
	dnsblLast   *dnsblEvent

	// The stats databases (pfb_unbound_sqlite.go). dbMu is _db_lock, held for every use of a connection, the retries of a
	// failed write included; dbRecoveryMu is _db_recovery_lock, taken before dbMu and never inside it. sqlite3ResolverCon and
	// sqlite3DnsblCon are pfb["sqlite3_resolver_con"] and pfb["sqlite3_dnsbl_con"]: the counters are enqueued only while
	// their database is open. metricsPrivacyEpochs is pfb["metrics_privacy_epochs"], written by init before the first
	// query and by a Core settings swap that turns client metrics on or off (nil: none). dbWorker is the DB I/O worker, nil when none runs (pfb["db_worker"] False), and dbDropped counts the events
	// its full queue refused (pfb["db_dropped"]).
	dbMu, dbRecoveryMu   sync.Mutex
	dbClosed             bool // set by closeDb under dbMu: no connection is opened again
	dbConns              map[int]*dbConn
	sqlite3ResolverCon   atomic.Bool
	sqlite3DnsblCon      atomic.Bool
	metricsPrivacyEpochs atomic.Pointer[map[int]string]
	// settingsMu orders a Core settings change's effects outside the snapshot (the control reader) before deinit's stop of
	// the control reader.
	settingsMu sync.Mutex
	dbWorker   atomic.Pointer[dbWorker]
	dbDropped  atomic.Int64

	// What the module serves without besides the DNSBL build (Frontend.Degraded): the settings that could not be read, and the
	// stats databases that could not be opened.
	settingsFailure, resolverDbFailure, dnsblDbFailure lossReason
}

// valueError stands for Python's ValueError.
type valueError struct{ msg string }

func (e *valueError) Error() string { return e.msg }

func pyStrip(s string) string { return strings.TrimFunc(s, pysem.IsSpace) }

func warnIfLegacyControlEnabled(enabled bool) {
	if enabled {
		logWarn("[pfBlockerNG]: DNSBL Control legacy DNS-TXT transport is enabled. It is " +
			"deprecated and less secure than the CLI and will be removed in a future " +
			"release; migrate CRON/Scheduler tasks to the 'pfblockerng dnsbl-control' CLI.")
	}
}

// dbOpenFailed logs that a stats database could not be opened and keeps the message as why its part is lost.
func (m *pfbUnbound) dbOpenFailed(loss *lossReason, file string) {
	why := statisticsUnopened.With(file)
	pyStderr("[pfBlockerNG]: " + why.Message + "\n")
	loss.Store(why)
}

// The names of the DNSBL and the Resolver databases the decider writes in its statistics folder (#4449).
const (
	DNSBLStatsFile    = "pfb_py_dnsbl.sqlite"
	ResolverStatsFile = "pfb_py_resolver.sqlite"
)

// newModuleSettings is the settings of a module before Core's are read: the defaults, and its statistics databases in statsDir.
func newModuleSettings(statsDir string) pfbSettings {
	var p pfbSettings
	// A setting not set here keeps Go's zero value, which is its Python default (False / "" / 0 / empty list).
	p.idnMode = IdnModeOff
	p.pythonIdnBlockMalicious = true
	p.pslIncludePrivate = true
	p.pslFeedPrivatePolicy = "honor"
	p.pslFeedIcannPolicy = "honor"
	p.decisiondbMax = decisionDBMaxDefault

	p.pfbPyDnsbl = filepath.Join(statsDir, DNSBLStatsFile)
	p.pfbPyResolver = filepath.Join(statsDir, ResolverStatsFile)
	return p
}

// initModule builds the module of opts: its settings from Core's projections, its DNSBL data from the snapshot file, the
// unlocks on top (snapshot_host.go). Settings that do not read, or a snapshot that does not load, are no error: the module
// serves without the DNSBL and reports it degraded.
func initModule(opts Options) (*pfbUnbound, error) {
	return initModuleWith(opts, func(m *pfbUnbound) (*pfbSettings, *snapshot, error) {
		return m.settingsFromProjections(opts.DNS, opts.Policy, opts.StatsDir)
	})
}

// initModuleWith is initModule with the settings and their tables read by settings.
func initModuleWith(opts Options, settings func(m *pfbUnbound) (*pfbSettings, *snapshot, error)) (module *pfbUnbound, err error) {
	m := &pfbUnbound{regexRuntime: newRegexRuntime(), readFile: os.ReadFile, logDir: opts.LogDir, statsDir: opts.StatsDir,
		maxmindDB: opts.MaxmindDB, rows: opts.Rows, rowsOnly: opts.RowsOnly, held: &Held{}, policiesOf: opts.PoliciesOf, published: opts.Published}
	m.redirectStderr() // sys.stderr is py_error.log from here on, as in init_standard
	defer func() {
		if err != nil {
			m.restoreStderr()
		}
	}()
	pfb := &m.pfb
	*pfb = newModuleSettings(opts.StatsDir)
	m.rcodeDB = rcodeNames()
	o := &m.overlay
	o.path, o.unlocks, o.logf = opts.Snapshot, opts.Unlocks, opts.Logf
	if o.logf == nil {
		o.logf = func(string, ...any) {}
	}
	o.base, o.tables = newSnapshot(), newSnapshot()
	o.base.safeSearchDB = nil // no SafeSearch table until a snapshot brings one
	set, tables, err := settings(m)
	if err != nil {
		failure := settingsUnread.With(err.Error())
		pyStderr("[pfBlockerNG]: " + failure.Message)
		m.settingsFailure.Store(failure)
		o.base.refuse, o.base.dnsblUnbuilt = true, settingsMissing.With(err.Error())
		set = pfb
	} else {
		o.tables = tables
		warnIfLegacyControlEnabled(set.pythonControlLegacy)
	}
	*pfb = *set

	// Until a snapshot loads, no Update has applied what the file records, so the defaults are served (issues #4806, #4828): all off
	// but pythonIdnBlockMalicious, which has no effect while IDN Blocking is off.
	defaults := newModuleSettings("")
	o.base.recordSettings(&defaults)
	if pfb.pythonEnable {
		lerr := m.openBase(o)
		m.snapshotServed.Store(lerr == nil && o.base.stale == nil)
		if lerr != nil {
			logInfo("[pfBlockerNG]: " + o.base.dnsblUnbuilt.Message)
		}
		if o.base.hasRules() {
			pfb.pythonBlacklist = true
		}
		// Validate the SQLite3 database connections. A false validate (issue #900) is the corrupt or broken database:
		// validateDbWithRecovery deletes the file and retries once, and one that still fails leaves its flag off, no
		// crash and no endless retry, but logged.
		if m.validateDbWithRecovery(dbResolver) {
			m.sqlite3ResolverCon.Store(true)
		} else {
			m.dbOpenFailed(&m.resolverDbFailure, ResolverStatsFile)
		}
		// Enable DNSBL statistics (issue #860).
		if m.dnsblStatsWanted(pfb) {
			if m.validateDbWithRecovery(dbDnsbl) {
				m.sqlite3DnsblCon.Store(true)
			} else {
				m.dbOpenFailed(&m.dnsblDbFailure, DNSBLStatsFile)
			}
		}
		// Open MaxMind db reader for DNS Reply GeoIP logging.
		m.openMaxmind()
	}

	// ADR-10: the first generation goes in through rebuildAndSwap like every later one, so a snapshot is always present for
	// operate(). The group epochs are read from the DNSBL database when it is composed (_db_group_epochs): the counter
	// authority a query takes from its snapshot.
	m.decisionDB = newLruCache[*decision](intOf(pfb.decisiondbMax))
	saved := *pfb // what the settings say, apart from m.pfb, which gets what is served below
	o.set = &saved
	m.rebuildAndSwap(func() (*snapshot, error) { return m.compose(o, false), nil })
	m.pfb = *m.snapshot.Load().settings
	if o.base != nil && o.base.backing != nil {
		o.mu.Lock()
		m.startVerify(o, o.base.backing)
		o.mu.Unlock()
	}
	m.dbCapturePrivacyEpochs()

	// Start the background DB-write worker (persistent sqlite connection, batched).
	m.startDbWorker()

	m.pfbSetupLogging()
	return m, nil
}

// rcodeNames is the RCODE table init_standard builds rcodeDB from (a table of its own per module): the name a reply row
// shows for a non-NOERROR return code. The reply log of the Go decider uses this same table; TestReplyLogRcodeNamesAreTheModulesOwnTable compares it with a literal copy.
func rcodeNames() map[int]string {
	return map[int]string{
		0:  "NoError",
		1:  "FormErr",
		2:  "ServFail",
		3:  "NXDOMAIN",
		4:  "NotImp",
		5:  "Refused",
		6:  "YXDomain",
		7:  "YXRRSet",
		8:  "NXRRSet",
		9:  "NotAuth",
		10: "NotZone",
		11: "DSOTYPENI",
		16: "BADVERS",
		17: "BADKEY",
		18: "BADTIME",
		19: "BADMODE",
		20: "BADNAME",
		21: "BADALG",
		22: "BADTRUNC",
		23: "BADCOOKIE",
	}
}

// deinit is deinit(): the reload, control and query watchers stop (each waited for at most watcherStopWait: Python's
// join(timeout=5)), the database worker drains and the connections close, the log writer writes what is queued and the
// GeoIP reader closes. The watchers come first, ahead of Python's close of the reader: a watcher mid-build must not meet a
// closed database. A query may still be inside Resolve (Frontend.Close runs after the gateway's drain bound): retired
// comes first, so that it publishes nothing, opens nothing and writes no log row from here on. A watcher that does not stop within its bound is
// left running, and retirement (above all, the closed database) is what keeps it from publishing or opening anything.
func (m *pfbUnbound) deinit() {
	m.publishMu.Lock()
	m.retired.Store(true) // before the stops: a watcher that outlives its bound publishes and opens nothing, and writes no log row, from here on
	for _, timer := range m.controlTimers {
		timer.Stop()
	}
	if live := m.snapshot.Load(); live != nil && live.backing != nil {
		// Keep settings and layer bypass keys readable for late callers/tests after Close while releasing all mmap refs.
		detached := *live
		detached.backing = nil
		detached.listed = nil
		if len(live.layers) > 0 {
			detached.layers = make(map[string]*snapshot, len(live.layers))
			for id, l := range live.layers {
				if l == nil {
					detached.layers[id] = nil
					continue
				}
				lc := *l
				lc.backing = nil
				lc.listed = nil
				detached.layers[id] = &lc
			}
		}
		m.publishSnapshot(&detached)
	}
	m.publishMu.Unlock()
	o := &m.overlay
	o.mu.Lock()
	if o.verifyCancel != nil {
		o.verifyCancel()
		o.verifyCancel = nil
		if o.base != nil && o.base.backing != nil {
			clearLoadingMark(o.base.backing.path)
		}
	}
	if o.base != nil && o.base.backing != nil {
		o.base.backing.release()
		o.base.backing = nil
	}
	o.mu.Unlock()
	m.verifyWG.Wait()
	m.closeDb()
	m.stopLogging()
	m.closeMaxmind()
	m.restoreStderr()
	logInfo("[pfBlockerNG]: pfb_unbound.py script exiting")
}

// acquireSnapshot loads the live snapshot and retains its mmap backing until the caller releases it.
func (m *pfbUnbound) acquireSnapshot() *snapshot {
	m.snapRefMu.RLock()
	s := m.snapshot.Load()
	if s != nil {
		s.backing.retain()
	}
	m.snapRefMu.RUnlock()
	return s
}

// publishSnapshot swaps m.snapshot to next, retaining next's backing and releasing the previous snapshot's backing.
// Caller must hold m.publishMu.
func (m *pfbUnbound) publishSnapshot(next *snapshot) {
	if next != nil {
		next.backing.retain()
	}
	m.snapRefMu.Lock()
	old := m.snapshot.Swap(next)
	m.snapRefMu.Unlock()
	if old != nil {
		old.backing.release()
	}
}

// finishSnapshot fills the fields init and a reload derive the same way once the strata are loaded into s: the group
// epochs (statsWanted opens the DNSBL database that holds them), the counts, and the TLD Allow roots and PSL policies of
// the settings. A snapshot's own settings are never written here.
func (m *pfbUnbound) finishSnapshot(s *snapshot, set *pfbSettings, statsWanted bool) {
	s.groupEpochs = m.dbGroupEpochs(statsWanted, s)
	s.counts = s.entries()
	s.regexCount = s.regexes()
	s.useSettings(set)
}

// regexCounter accumulates the regex count across Baseline and Group Policy layers without retaining built snapshots.
type regexCounter struct {
	n       int
	counted map[[3]string]bool // by group, pattern and exclusions
}

func (c *regexCounter) addBase(s *snapshot) {
	for _, db := range []*regexDB{s.regexDB, s.allowRegexDB, s.userRegexDB, s.userAllowRegexDB} {
		for _, e := range db.items() {
			if e.log == "" {
				c.n++
			}
		}
	}
	c.counted = map[[3]string]bool{}
	c.add(s, 0)
}

func (c *regexCounter) addLayer(l *snapshot) {
	if l != nil { // nil for one that bypasses all
		c.add(l, 1)
	}
}

func (c *regexCounter) add(l *snapshot, step int) {
	for _, db := range []*regexDB{l.regexDB, l.userRegexDB} {
		for _, e := range db.items() {
			if key := [3]string{e.groupOwner, e.text(), strings.Join(e.denyAllow, "|")}; !c.counted[key] && e.log == "" {
				c.counted[key], c.n = true, c.n+step
			}
		}
	}
}

// regexes is the count of the regex patterns s holds: Baseline's, block and allow, and those that only Group Policies block by, each
// pattern of a DNSBL group once however many policies have it. Those of a Custom Source of regular
// expressions are entries of its group instead: they are not reported as DNSBL_Regex.
func (s *snapshot) regexes() int {
	var c regexCounter
	c.addBase(s)
	for _, l := range s.layers {
		c.addLayer(l)
	}
	return c.n
}

// useSettings takes the TLD Allow roots and the PSL policies of the settings.
func (s *snapshot) useSettings(set *pfbSettings) {
	s.tldAllowRoots = selectedTldRoots(set.tldAllowList)
	s.hasTldAllowRoots = true
	s.pslIncludePrivate = set.pslIncludePrivate
	s.pslAllowPrivate = set.pslAllowPrivate
	s.pslFeedPrivatePolicy = set.pslFeedPrivatePolicy
	s.pslFeedIcannPolicy = set.pslFeedIcannPolicy
}

// entries is the number of names that s blocks, exact, wildcard and with an asterisk.
func (s *snapshot) entries() int {
	data, zone, _, _, _ := s.listed.counts()
	n := len(s.dataDB) + len(s.zoneDB) + data + zone
	for _, db := range []*regexDB{s.regexDB, s.userRegexDB} {
		for _, e := range db.items() {
			if e.mask != nil {
				n++
			}
		}
	}
	return n
}

// hasRules is whether the snapshot can decide a name. An exact entry that TOP1M spared counts: it blocks where a policy turned TOP1M off.
func (s *snapshot) hasRules() bool {
	_, _, spared, _, _ := s.listed.counts()
	return s.entries()+len(s.top1mSpared)+spared+s.regexDB.len()+s.allowRegexDB.len()+s.userRegexDB.len()+s.userAllowRegexDB.len() > 0
}

// blocking has DNSBL block, or not.
func (p *pfbSettings) blocking(on bool) { p.pythonBlacklist, p.dnsblDisabled = on, !on }

func isUnknown(x string) string {
	if x == "" {
		return "Unknown"
	}
	return x
}

func getQNameQstate(qstate *moduleQstate) string {
	qName := ""
	name := ""
	if qstate != nil {
		name = qstate.qinfo.qnameStr
		if pyStrip(name) == "" && qstate.returnMsg != nil {
			name = qstate.returnMsg.qinfo.qnameStr
		}
	}
	if pyStrip(name) != "" {
		qName = strings.TrimRight(name, ".")
	}
	return isUnknown(qName)
}

// getQIp is the client address; mesh_info.reply_list.query_reply.addr is flattened to qstate.clientIP.
func getQIp(qstate *moduleQstate) string {
	qIP := ""
	if qstate != nil {
		qIP = qstate.clientIP
	}
	return isUnknown(qIP)
}

// isFile is os.path.isfile: a regular file, a symlink to one included.
func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// queryLayer is one DNS Policy Layer of a query: the snapshot it decides by, what the policies before it turned off, and the start of its
// keys in the decision cache, which names every policy up to it. Clients with the same policies share verdicts and no others do.
type queryLayer struct {
	snap *snapshot
	off  Features
	key  string
}

// layersOf are the layers that decide for the query's client: its policies in order, then Baseline; one that bypasses all ends them, and
// bypassed is its ID. A client on the bypass list has none.
func (m *pfbUnbound) layersOf(snap *snapshot, qstate *moduleQstate) (layers []queryLayer, bypassed string) {
	if gpBypassed(snap, qstate) {
		return nil, ""
	}
	var key string
	var off Features
	if addr, err := netip.ParseAddr(qstate.clientIP); err == nil && len(snap.layers) > 0 && m.policiesOf != nil {
		for _, id := range m.policiesOf(snap.clients, addr) {
			l, found := snap.layers[id] // a policy that an Update gave no layer does not apply; Baseline is none
			switch {
			case !found:
			case l == nil:
				return layers, id
			default:
				key += id + "\x00"
				layers = append(layers, queryLayer{l, off, key})
				off |= l.off
			}
		}
	}
	if key != "" {
		key += "\x00" // not the last policy's key
	}
	return append(layers, queryLayer{snap, off, key}), ""
}

// listFeatures are the features that turn a list of the SafeSearch table off.
var listFeatures = map[string]Features{"safesearch": FeatureSafeSearch, "youtube": FeatureYouTube, "doh": FeatureDoH}

// safesearchEntry looks up, and memoizes on the Decision, the SafeSearch entry for a name in a layer: the matched entry, or
// false for no match. The verdict lives on the name's Decision (safesearch axis): UNSET = not yet evaluated, an entry
// = rewrite, nil = no match. The pre-resolution (NEW) and post-resolution (MODDONE) passes share it.
func safesearchEntry(memo *lruCache[*decision], l *queryLayer, qNameOriginal string) (safeSearchEntry, bool) {
	snap := l.snap
	if !snap.settings.safeSearchDB {
		return safeSearchEntry{}, false
	}
	dec := decisionFor(memo, l.key+qNameOriginal, snap.gen)
	if dec.getSafesearch() == UNSET {
		entry, found := snap.safeSearchDB[qNameOriginal]
		// Validate 'www.' Domains
		if !found && !strings.HasPrefix(qNameOriginal, "www.") {
			entry, found = snap.safeSearchDB["www."+qNameOriginal]
		}
		if found && l.off&listFeatures[entry.list] == 0 {
			dec.setSafesearch(entry)
		} else {
			dec.setSafesearch(nil)
		}
	}
	entry, found := dec.getSafesearch().(safeSearchEntry)
	return entry, found
}

// ipNet is ipaddress.ip_network(text, strict=False): the network as a prefix, and for a host network (the prefix is
// the family's full length) the key str(network_address), a zone id included.
type ipNet struct {
	prefix netip.Prefix
	host   bool
	key    string
}

// prefixFromPrefixString is _prefix_from_prefix_string: ASCII digits, at most maxBits.
func prefixFromPrefixString(text string, maxBits int) (int, bool) {
	if !pysem.IsASCIIDigits(text) {
		return 0, false
	}
	value := 0
	for i := range len(text) {
		value = min(value*10+int(text[i]-'0'), maxBits+1) // saturates: leading zeros are fine, size is not
	}
	return value, value <= maxBits
}

// prefixFromIPInt is _prefix_from_ip_int for IPv4: the prefix length of a netmask (1* then 0*).
func prefixFromIPInt(ip uint32) (int, bool) {
	trailing := 32
	if ip != 0 {
		trailing = bits.TrailingZeros32(ip)
	}
	prefix := 32 - trailing
	return prefix, uint64(ip)>>trailing == uint64(1)<<prefix-1
}

// ipv4PrefixFromMask is IPv4Network's netmask argument: a prefix length, else a netmask, else a hostmask.
func ipv4PrefixFromMask(mask string) (int, bool) {
	if prefix, ok := prefixFromPrefixString(mask, 32); ok {
		return prefix, true
	}
	value, err := pysem.IPv4Address(mask)
	if err != nil {
		return 0, false
	}
	if prefix, ok := prefixFromIPInt(value); ok {
		return prefix, true
	}
	return prefixFromIPInt(^value)
}

func ipNetwork(text string) (ipNet, bool) {
	address, mask, hasMask := strings.Cut(text, "/")
	if strings.Contains(mask, "/") {
		return ipNet{}, false
	}
	if value, err := pysem.IPv4Address(address); err == nil {
		prefixLen := 32
		if hasMask {
			var ok bool
			if prefixLen, ok = ipv4PrefixFromMask(mask); !ok {
				return ipNet{}, false
			}
		}
		network := netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, value&(^uint32(0)<<(32-prefixLen)))))
		return ipNet{netip.PrefixFrom(network, prefixLen), prefixLen == 32, network.String()}, true
	}
	packed, err := pysem.IPv6Address(address)
	if err != nil {
		return ipNet{}, false
	}
	prefixLen := 128
	if hasMask {
		var ok bool
		if prefixLen, ok = prefixFromPrefixString(mask, 128); !ok {
			return ipNet{}, false
		}
	}
	host := [16]byte(packed)
	if prefixLen == 128 {
		key := netip.AddrFrom16(host).String()
		if _, scope, hasScope := strings.Cut(address, "%"); hasScope {
			key += "%" + scope
		}
		return ipNet{netip.PrefixFrom(netip.AddrFrom16(host), 128), true, key}, true
	}
	for i := range host {
		keep := min(max(prefixLen-8*i, 0), 8)
		host[i] &= byte(0xFF << (8 - keep))
	}
	network := netip.AddrFrom16(host)
	return ipNet{netip.PrefixFrom(network, prefixLen), false, network.String()}, true
}

// loadGpBypassList loads the Group Policy bypass list, setting pfb's gpListDB flag. A full-length entry (a bare IP, /32, /128) is
// an exact gpListDB key, the one structure a runtime add/removebypass edits, and a shorter prefix is a gpNetDB network. An
// unparseable row is reported and skipped, never aborting the rest of the load.
func (m *pfbUnbound) loadGpBypassList(rows []string, pfb *pfbSettings, snap *snapshot) {
	for i, row := range rows {
		network, ok := ipNetwork(row)
		if !ok {
			pyStderr(fmt.Sprintf("[pfBlockerNG]: Failed to parse: GP_Bypass_List: row:%d line:%s", i, row))
			continue
		}
		if network.host {
			snap.gpListDB[network.key] = 0
		} else {
			snap.gpNetDB = append(snap.gpNetDB, network.prefix)
		}
	}
	if len(snap.gpListDB) > 0 || len(snap.gpNetDB) > 0 {
		pfb.gpListDB = true
	}
}

// gpNetMatch is whether client address qIP lies inside a configured gpNetDB network.
// shortcut: linear scan; fine for an admin-sized list, use a prefix trie if it reaches thousands.
func gpNetMatch(gpNetDB []netip.Prefix, qIP string) bool {
	packed, err := pysem.IPAddress(qIP)
	if err != nil {
		return false
	}
	addr, _ := netip.AddrFromSlice(packed)
	return slices.ContainsFunc(gpNetDB, func(network netip.Prefix) bool { return network.Contains(addr) })
}

// gpBypassed is whether the query's client is on the Group Policy bypass list (exact IP or CIDR).
func gpBypassed(snap *snapshot, qstate *moduleQstate) bool {
	if !snap.settings.gpListDB {
		return false
	}
	qIP := getQIp(qstate)
	if qIP == "Unknown" {
		return false
	}
	_, listed := snap.gpListDB[qIP]
	return listed || (len(snap.gpNetDB) > 0 && gpNetMatch(snap.gpNetDB, qIP))
}

// convertOther decodes an rr_data payload shaped like an uncompressed RFC 1035 3.3.1 domain name: a 2-byte RDATA
// length prefix (as convert_ipv4 / convert_ipv6 read it) and labels (a 1-63 length octet, that many bytes), ended by a
// zero-length root label. A length octet over 63 (a compression pointer) or one that overruns the buffer is malformed,
// and so is a bare root label with no labels: "Unknown". A TXT character-string has no root terminator, so a buffer
// that ends mid-walk without a zero octet still returns the labels read so far (the lenient case).
func convertOther(x []byte) string {
	final := ""
	if len(x) > 0 {
		var labels []string
		buf := x[min(2, len(x)):]
		pos := 0
		malformed, rooted := false, false
		for pos < len(buf) {
			length := int(buf[pos])
			pos++
			if length == 0 {
				rooted = true
				break
			}
			if length > 63 || pos+length > len(buf) {
				malformed = true
				break
			}
			label := make([]rune, length)
			for i, b := range buf[pos : pos+length] {
				label[i] = rune(b) // decode("latin-1")
			}
			labels = append(labels, string(label))
			pos += length
		}
		if !malformed && (len(labels) > 0 || rooted) {
			final = strings.Join(labels, ".")
		}
	}
	return isUnknown(final)
}

// regexDBUpdate is dict.update: a new name is appended, an existing one keeps its position and takes the new entry.
func regexDBUpdate(dst, src *regexDB) {
	for name, entry := range src.items() {
		dst.set(name, entry)
	}
}

// intOf is an int64 setting as an int; a value past int's range saturates (32-bit), where Python's int does not.
func intOf(value int64) int {
	if value > math.MaxInt {
		return math.MaxInt
	}
	if value < math.MinInt {
		return math.MinInt
	}
	return int(value)
}

// rebuildAndSwap is ADR-10's single fail-closed step: build a brand-new snapshot, publish it atomically, reset the
// query memo. buildSnapshot returns a snapshot built off to the side (it must write nothing live) or an error for a
// failed build; a nil snapshot is a failed build too, and so is a panic of the builder, which is logged like an error
// (Python's `except Exception`). On success the new snapshot is stored, decisionDB is cleared
// (the clear alone is no guard, since a query that captured the OLD snapshot can memoize after it, issue #1074:
// every memo is also stamped with its snapshot's generation, and a reader rejects a foreign one), the regex runtime is
// reset; the new snapshot carries its counts and reject tally, which Core's GetDNSStatus reports (#4459). On
// failure the old snapshot and the memo are untouched, so the resolver keeps serving the last good lists.
//
// The snapshot carries its settings. Python flips pfb["python_blacklist"] after the swap when the new lists have any
// block or allow stratum (a regex-only reload into a module that had no lists must start blocking); here the flip is
// made on a copy of the settings before the snapshot is published, because a published snapshot is never written.
// The base is the builder's own settings, else the live snapshot's (the module's at init). The base is read and the
// next snapshot stored under publishMu, so a control command that lands meanwhile is carried, not overwritten.
// A swap that newly satisfies _dnsbl_stats_wanted (python_blacklist just flipped on) opens the DNSBL database init left
// closed (issues #862, #870).
//
// A snapshot built with carryRuntime (a reload) takes safeSearchDB, gpListDB and gpNetDB from the live snapshot
// at the same moment, under publishMu: Python keeps them as module globals a swap never touches, so a runtime addbypass
// survives it and one that lands while the reload builds is carried. What control commands hold goes on top of any swap
// (Held.putOn), so that neither new lists nor new settings undo a command. A published table is never written (a control
// command clones before it writes), so the new snapshot shares the live one's maps.
func (m *pfbUnbound) rebuildAndSwap(buildSnapshot func() (*snapshot, error)) bool {
	next, err := func() (next *snapshot, err error) {
		defer func() { // Python's `except Exception` around build_snapshot(): a raise reads as a returned failure
			if v := recover(); v != nil {
				err = fmt.Errorf("%v", v)
			}
		}()
		return buildSnapshot()
	}()
	if err != nil {
		pyStderr("[pfBlockerNG]: DNSBL rebuild failed, keeping current snapshot: " + err.Error())
		return false
	}
	if next == nil {
		return false
	}

	m.publishMu.Lock()
	if m.retired.Load() {
		m.publishMu.Unlock()
		return false
	}
	base := next.settings
	if base == nil {
		base = &m.pfb
		if live := m.snapshot.Load(); live != nil {
			base = live.settings
		}
	}
	settings := *base
	if next.hasRules() {
		settings.pythonBlacklist = true
	}
	next.settings = &settings
	if next.carryRuntime {
		if live := m.snapshot.Load(); live != nil {
			safeSearch := next.safeSearchDB
			next.safeSearchDB, next.gpListDB, next.gpNetDB = live.safeSearchDB, live.gpListDB, live.gpNetDB
			if next.freshSafeSearch {
				next.safeSearchDB = safeSearch
			}
		}
	}
	if next.freshSafeSearch {
		settings.safeSearchDB = next.safeSearchDB != nil
	}
	m.held.putOn(next, &settings)

	m.publishSnapshot(next)
	m.tell()
	m.publishMu.Unlock()
	m.decisionDB.clear()
	// #714 FIX #2: a swap installs brand-new regex DBs, so the warn suppression keyed on a rule name must not outlive it.
	m.regexRuntime.reset()
	m.openDnsblStatsDbIfWanted(&settings)
	return true
}

// tell says that a snapshot was published.
func (m *pfbUnbound) tell() {
	if m.published != nil {
		m.published()
	}
}

// ssAnswerHasCnameTo is whether the resolved answer carries a CNAME pointing at target. It identifies the post-restart
// pass of the SafeSearch CNAME redirect: the iterator has chased the orig -> CNAME -> target referral we planted, so
// the answer now contains that CNAME. A genuine answer for the original name would not CNAME to our SafeSearch target.
func ssAnswerHasCnameTo(qstate *moduleQstate, target string) bool {
	rm := qstate.returnMsg
	if rm == nil || rm.rep == nil {
		return false
	}
	rep := rm.rep
	target = pysem.Lower(strings.TrimRight(target, "."))
	for i := range rep.anNumrrsets {
		rr := rep.rrsets[i]
		if rr.rk.typeStr != "CNAME" {
			continue
		}
		for j := range rr.entry.data.count {
			if pysem.Lower(strings.TrimRight(convertOther(rr.entry.data.rrData[j]), ".")) == target {
				return true
			}
		}
	}
	return false
}

// ssAnswerHasAddress is whether the resolved answer carries at least one A/AAAA RRset. On the post-restart pass this
// means the iterator successfully chased the CNAME to the target's address; its absence means the target gave none.
func ssAnswerHasAddress(qstate *moduleQstate) bool {
	rm := qstate.returnMsg
	if rm == nil || rm.rep == nil {
		return false
	}
	rep := rm.rep
	for i := range rep.anNumrrsets {
		if typeStr := rep.rrsets[i].rk.typeStr; typeStr == "A" || typeStr == "AAAA" {
			return true
		}
	}
	return false
}

// safesearchCnameRedirect is the SafeSearch CNAME redirect (e.g. duckduckgo.com -> safe.duckduckgo.com). Unbound will
// not chase a CNAME a module hands it (NLnetLabs/unbound #976), so this uses the field-proven nxforward technique
// post-resolution (MODDONE):
//
//  1. First pass: plant the synthetic orig -> CNAME -> target into Unbound's message cache as a REFERRAL and restart
//     the iterator (MODULE_RESTART_NEXT) so the ITERATOR chases the target's A/AAAA itself. If the plant fails to
//     store (real Unbound's silent falsy failure -- issue #749), restarting would chase a referral that was never
//     actually cached, so the query ends in MODULE_ERROR -- never MODULE_RESTART_NEXT on a failed store.
//  2. Post-restart pass (the answer now carries our CNAME): if the chase produced an address, force rep.security so
//     the unsigned synthesized hop is not marked bogus (the historical DNSSEC blocker, issue #149), re-cache as a
//     final answer and finish -- a failure to re-cache here (issue #749) only means the chased answer isn't cached,
//     not that the already-built, already-validated reply is invalid, so it still finishes; if the chase produced no
//     address, the target's own reply stands (issue #4688) and normal processing logs and finishes it.
//
// Runs only for A/AAAA queries. Returns true if it took over the query (the caller must return true), false to let
// normal processing continue.
func safesearchCnameRedirect(id int, qstate *moduleQstate, qType uint16, isSafeSearch safeSearchEntry) bool {
	target := isSafeSearch.aaaa
	if target == "" || (qType != RR_TYPE_A && qType != RR_TYPE_AAAA) {
		return false
	}

	// Post-restart pass: the iterator has chased our planted CNAME.
	if ssAnswerHasCnameTo(qstate, target) {
		if !ssAnswerHasAddress(qstate) {
			return false // the target's own reply stands (issue #4688)
		}
		qstate.returnRcode = RCODE_NOERROR
		// The orig->target hop is synthesized (unsigned); without this the validator marks a signed original zone
		// bogus -> SERVFAIL (issue #149).
		qstate.returnMsg.rep.security = secStatusInsecure
		invalidateQueryInCache(qstate, qstate.qinfo)
		qstate.noCacheStore = 0
		if !storeQueryInCache(qstate, qstate.qinfo, qstate.returnMsg.rep, 0) {
			// A cache-store failure must not SERVFAIL an already-built, already-validated answer -- log it and
			// finish anyway (issue #749).
			logInfo(fmt.Sprintf("[pfBlockerNG]: SafeSearch: failed to re-cache chased answer for %s", qstate.qinfo.qnameStr))
		}
		qstate.extState[id] = MODULE_FINISHED
		return true
	}

	// First pass: plant the synthetic CNAME referral and restart the iterator.
	qname := qstate.qinfo.qnameStr
	cnameMsg := newDNSMessage(qname, qType, RR_CLASS_IN, PKT_QR|PKT_RD|PKT_RA)
	cnameMsg.answer = append(cnameMsg.answer, fmt.Sprintf("%s 300 IN CNAME %s", qname, target)) // 300: the TTL of every shipped row
	if !cnameMsg.setReturnMsg(qstate) {
		qstate.extState[id] = MODULE_ERROR
		return true
	}
	invalidateQueryInCache(qstate, qstate.returnMsg.qinfo)
	if !storeQueryInCache(qstate, qstate.returnMsg.qinfo, qstate.returnMsg.rep, 1) {
		// The planted referral isn't actually in cache -- restarting the iterator would chase nothing and fruitlessly
		// loop back into this first pass (issue #749).
		logInfo(fmt.Sprintf("[pfBlockerNG]: SafeSearch: failed to store planted CNAME referral for %s", qname))
		qstate.extState[id] = MODULE_ERROR
		return true
	}
	qstate.noCacheStore = 1
	qstate.extState[id] = MODULE_RESTART_NEXT
	return true
}

// operate is the module's query callback. A query's matcher snapshot is Loaded once, on its first event, into
// qstate.snap, with the layers that apply to its client, and every later event (MODDONE, the CNAME pass) reuses both; Python
// re-reads the module's _snapshot per event, the owner's 2026-11-09 rule makes one query one generation. Every reader below (noAAAA,
// SafeSearch, Group Policy, evaluate_domain, the settings) reads that snapshot, never a field of m a swap could change.
//
// evaluate says what the layers decide, and act does it.
func (m *pfbUnbound) operate(id int, event int, qstate *moduleQstate, qdata any) bool {
	q := &layerQuery{qstate: qstate, id: id, event: event, qType: qstate.qinfo.qtype, name: pysem.Lower(getQNameQstate(qstate)), client: getQIp(qstate)}
	if qstate.snap == nil {
		qstate.snap = m.snapshot.Load()
	}
	if !qstate.layersInit {
		qstate.layersInit = true
		var bypassed string
		if qstate.layers, bypassed = m.layersOf(qstate.snap, qstate); bypassed != "" {
			qstate.by = decidedBy{bypassed, "bypass", ""}
		}
	}
	if q.unresolved() && m.legacyControl(q) {
		if m.trace != nil {
			m.trace.Control = true
		}
		return true
	}
	if len(qstate.layers) == 0 {
		// A bypassed answer stays out of the shared cache, so it never reaches another client (issue #3508).
		qstate.noCacheStore = 1
	}
	if m.trace != nil {
		m.trace.begin(q)
	}
	v := m.evaluate(q)
	if m.trace != nil {
		m.trace.verdict(q, v)
	}
	if m.act(q, v) {
		return true
	}

	switch {
	case q.unresolved():
		qstate.extState[id] = MODULE_WAIT_MODULE
	case event == MODULE_EVENT_MODDONE:
		if qstate.returnMsg != nil {
			m.getDetailsReply("reply", nil, qstate, qstate.returnMsg.rep, &logKwargs{pfbAddr: &q.client})
		} else {
			m.getDetailsReply("reply", nil, qstate, nil, nil)
		}
		qstate.extState[id] = MODULE_FINISHED
	default:
		logErr("[pfBlockerNG]: BAD event")
		qstate.extState[id] = MODULE_ERROR
	}
	return true
}

// layerQuery is one event of a query on its way through the layers.
type layerQuery struct {
	qstate       *moduleQstate
	id, event    int
	qType        uint16
	name, client string
}

// unresolved is whether Unbound has not been asked yet.
func (q *layerQuery) unresolved() bool {
	return q.event == MODULE_EVENT_NEW || q.event == MODULE_EVENT_PASS
}

// answer ends the query with msg.
func (q *layerQuery) answer(msg *DNSMessage) {
	if !msg.setReturnMsg(q.qstate) {
		q.qstate.extState[q.id] = MODULE_ERROR
		return
	}
	q.qstate.returnRcode = RCODE_NOERROR
	q.qstate.returnMsg.rep.security = secStatusIndeterminate
	q.qstate.extState[q.id] = MODULE_FINISHED
}

// refuse ends the query with a bare NXDOMAIN.
func (q *layerQuery) refuse() {
	q.qstate.returnRcode = RCODE_NXDOMAIN
	q.qstate.extState[q.id] = MODULE_FINISHED
}

// noData gives msg the SOA that an empty answer has: RFC 2308 Type-2 NODATA (issue #3224).
func noData(msg *DNSMessage, name string) *DNSMessage {
	msg.authority = append(msg.authority, fmt.Sprintf("%s. 3600 IN SOA %s", name, DNSBL_NODATA_SOA_RDATA))
	return msg
}

// decided records what l decided, for the reply's log row.
func (q *layerQuery) decided(l *queryLayer, action, rule string) {
	q.qstate.by = decidedBy{l.snap.policyID, action, rule}
}

// verdict is what the layers decide of a query: evaluate works it out and act does it.
type verdict struct {
	layer     int             // the index of the one that decides, where action is not ""
	action    string          // noaaaa, block, safesearch or permit; "" is nothing
	rule      string          // what the action is by: the name asked, or the Permit that matched; a block's is in dnsbl
	dnsbl     *dnsblDecision  // of a block: of the name asked, or of the alias that it is by
	safe      safeSearchEntry // of safesearch
	alias     int             // the index of the layer that permits an alias by aliasRule, where that is not "": a policy rather than Baseline
	aliasRule string
	over      *outranked  // the block that an allow outranked, of the name asked before those of its aliases; nil for none
	alerts    []nameAlert // those of verdicts that were not memoized yet
}

// nameAlert is an IDN alert for a name that is not blocked.
type nameAlert struct {
	name  string
	layer int
	idnAlert
}

// The strengths of what a layer says of a name. The strongest of all layers decides, and of equals the first (issue #6096): whatever the
// user wrote, then the blocks of the settings, then the feeds and TOP1M.
const (
	StrengthFeed = 1 + iota
	StrengthSetting
	StrengthUser
)

func strengthOf(band int) int {
	switch {
	case band > PRIO_SETTING_BLOCK:
		return StrengthUser
	case band == PRIO_SETTING_BLOCK:
		return StrengthSetting
	case band > 0:
		return StrengthFeed
	}
	return 0
}

// mergedName is what the layers added so far say of one name.
type mergedName struct {
	strength int
	band     int    // of what decides, which tells apart two rules of one strength in one layer
	layer    int    // the one that decides, where strength is not 0
	blocked  bool   // what it decides
	rule     string // by which it permits the name
	dnsbl    *dnsblDecision
	blocker  int            // the first layer whose block decided when it was added; -1 for none
	listed   *dnsblDecision // the strongest block found, also one that its own layer lifts; nil for none
	listedBy int            // the layer that found it
}

// add takes what the next layer says: a block or a permit with its band and its rule, or nothing with band 0.
func (n *mergedName) add(layer int, by allowRule, blocked bool, dnsbl *dnsblDecision) {
	strength := strengthOf(by.band)
	if blocked {
		strength = max(strength, StrengthFeed) // a rule without a band blocks as a feed's
	}
	if strength > n.strength {
		n.strength, n.band, n.layer, n.blocked, n.dnsbl, n.rule = strength, by.band, layer, blocked, dnsbl, by.rule
		if blocked && n.blocker < 0 {
			n.blocker = layer
		}
	}
}

// lists takes the block that the next layer found.
func (n *mergedName) lists(layer int, dnsbl *dnsblDecision) {
	if n.listed == nil || strengthOf(dnsbl.blockBand) > strengthOf(n.listed.blockBand) {
		n.listed, n.listedBy = dnsbl, layer
	}
}

// outranked is the block found for a name whose block does not stand, with the allow that beat it: that of the layer which decided, or of the
// block's own layer where the other is weaker than the block, or as strong and of a later layer. Within one layer the bands tell which is
// weaker. It is nil where no layer found a block.
func (n *mergedName) outranked(layers []queryLayer) *outranked {
	d := n.listed
	if d == nil {
		return nil
	}
	by := decidedBy{layers[n.layer].snap.policyID, "permit", n.rule}
	block := max(strengthOf(d.blockBand), StrengthFeed)
	weaker := n.strength < block || n.strength == block && n.layer > n.listedBy || n.layer == n.listedBy && n.band < d.blockBand
	if d.inWhitelist && weaker {
		by = decidedBy{d.policyID, "permit", cmp.Or(d.permit, d.allow.rule)}
		if d.temporary == "unlock" {
			by.action = "unlock"
		}
	}
	return &outranked{d.match(), by}
}

// evaluate merges what the layers say of the name and of its CNAME targets, Baseline last (mergedName; Group Policies in
// docs/misc/architecture-notes.md, also for noAAAA and SafeSearch, which keep their place among the layers).
// The name is judged again with Unbound's answer, so a decision must come out the same both times.
func (m *pfbUnbound) evaluate(q *layerQuery) (v verdict) {
	layers := q.qstate.layers
	name := mergedName{blocker: -1}
	permits := make([]allowRule, len(layers)) // what permits the name asked in each layer, which covers its aliases
	stands := func(n mergedName) bool {       // whether the block n does, against what changes the answer
		return n.blocked && (v.action == "" || n.blocker <= v.layer || n.strength == StrengthUser)
	}
	block := func(qName string, n mergedName) verdict {
		alerts := slices.DeleteFunc(v.alerts, func(a nameAlert) bool { return a.name == qName && a.layer > n.layer })
		return verdict{layer: n.layer, action: "block", dnsbl: n.dnsbl, alerts: alerts}
	}

	for i := range layers {
		l := &layers[i]
		if v.action == "" {
			if rule := m.noAAAARule(q, l); rule != "" {
				v.layer, v.action, v.rule = i, actionNoAAAA, rule
				if !name.blocked {
					if m.trace != nil {
						m.trace.layer(m, q, i, nil)
					}
					return v
				}
			}
		}
		dnsbl := m.judge(q, i, q.name, &v)
		if m.trace != nil {
			m.trace.layer(m, q, i, dnsbl)
		}
		if dnsbl != nil {
			listed := m.blocks(q, l) && dnsbl.isFound
			if listed {
				name.lists(i, dnsbl)
			}
			blocked := listed && !dnsbl.inWhitelist
			if !blocked && dnsbl.permit != "" {
				permits[i] = allowRule{band: dnsbl.band, rule: dnsbl.permit}
			}
			if blocked || dnsbl.permit != "" {
				name.add(i, allowRule{band: dnsbl.band, rule: dnsbl.permit}, blocked, dnsbl)
			}
		}
		if v.action == "" && !(name.blocked && i == len(layers)-1) { // no later layer lifts that block
			if entry, applies := m.safeSearch(q, l); applies {
				v.layer, v.action, v.rule, v.safe = i, "safesearch", q.name, entry
			}
		}
		if name.strength == StrengthUser {
			break // no layer after it changes that
		}
	}
	if stands(name) {
		return block(q.name, name)
	}
	v.over = name.outranked(layers)

	aliases := m.aliases(q)
	validates := make([]bool, len(layers))
	for i := range layers {
		validates[i] = len(aliases) > 0 && m.validates(q, &layers[i])
	}
	if !slices.Contains(validates, true) {
		aliases = nil // no layer blocks one
	}
	for _, alias := range aliases {
		target := mergedName{blocker: -1}
		for i := range layers {
			var dnsbl *dnsblDecision
			allow, blocked, snap := permits[i], false, layers[i].snap
			locked := lockedDomain(alias, snap.lockDB)
			if locked {
				allow = allowRule{} // the lock beats what permits the name asked too
			}
			if validates[i] {
				dnsbl = m.judge(q, i, alias, &v)
				if m.trace != nil {
					m.trace.alias(q, i, alias, dnsbl)
				}
				listed := m.blocks(q, &layers[i]) && dnsbl.isFound
				if listed {
					target.lists(i, dnsbl)
				}
				if blocked = listed && !dnsbl.inWhitelist; blocked {
					allow.band = dnsbl.band
				} else if dnsbl.permit != "" && !lockedDomain(q.name, snap.lockDB) {
					allow.take(dnsbl.band, dnsbl.permit, false)
				}
			} else if !locked && !lockedDomain(q.name, snap.lockDB) { // it blocks no target, but what the user permits in it counts
				if allowed, rule := userPermit(alias, m.config(&layers[i]), snap.containers()); allowed > 0 {
					allow.take(allowed, rule, false)
					dnsbl = &dnsblDecision{permit: rule, band: allowed, policyID: snap.policyID}
				}
			}
			if target.add(i, allow, blocked, dnsbl); target.strength == StrengthUser {
				break
			}
		}
		if stands(target) {
			return block(alias, target)
		}
		if v.over == nil {
			v.over = target.outranked(layers)
		}
		if d := target.dnsbl; !target.blocked && d != nil && d.permit != "" && (d.policyID != "" || v.aliasRule == "") {
			v.alias, v.aliasRule = target.layer, d.permit
		}
	}

	byPolicy := v.aliasRule != "" && layers[v.alias].snap.policyID != "" // the reply's row names it rather than Baseline
	if v.action == "" && name.strength > 0 && !name.blocked && !(byPolicy && layers[name.layer].snap.policyID == "") {
		v.layer, v.action, v.rule = name.layer, "permit", name.dnsbl.permit
	}
	return v
}

// noAAAARule is the rule by which l has no IPv6 address for the name asked, "" for none. The verdict is memoized on the name's Decision
// (noaaaa axis): UNSET = not yet evaluated, true = block, false = allow.
func (m *pfbUnbound) noAAAARule(q *layerQuery, l *queryLayer) string {
	snap := l.snap
	if !q.unresolved() || q.qType != RR_TYPE_AAAA || !snap.settings.noAAAADB || l.off&FeatureNoAAAA != 0 {
		return ""
	}
	dec := decisionFor(m.decisionDB, l.key+q.name, snap.gen)
	if dec.getNoaaaa() == UNSET {
		dec.setNoaaaa(evaluateNoaaaa(q.name, snap.noAAAADB))
	}
	if blocked, _ := dec.getNoaaaa().(bool); !blocked {
		return ""
	}
	if wild, exact := snap.noAAAADB[q.name]; exact && wild {
		return "." + q.name
	} else if parent, found := findNoaaaaWildcardParent(q.name, snap.noAAAADB); !exact && found {
		return "." + parent
	}
	return q.name
}

// safeSearch is the SafeSearch entry by which l answers the query, and whether there is one.
func (m *pfbUnbound) safeSearch(q *layerQuery, l *queryLayer) (entry safeSearchEntry, applies bool) {
	entry, found := safesearchEntry(m.decisionDB, l, q.name)
	if !found {
		return entry, false
	}
	address := q.qType == RR_TYPE_A || q.qType == RR_TYPE_AAAA
	switch entry.a {
	case "nxdomain":
		return entry, true
	case "cname":
		return entry, address && entry.aaaa != ""
	}
	return entry, address && q.unresolved() && (q.qType == RR_TYPE_AAAA || entry.a != "")
}

// act does what the layers decide: the answer, the log rows and the counters. It returns whether the query is over with it.
func (m *pfbUnbound) act(q *layerQuery, v verdict) (answered bool) {
	qstate := q.qstate
	for _, a := range v.alerts {
		listenerIP, listenerInterface := getQListener(qstate, nil)
		m.logIdnAlert(a.name, q.client, a.idnAlert, getQType(qstate, nil), getQTransport(qstate, nil), listenerIP, listenerInterface)
	}
	if v.aliasRule != "" && qstate.by.action != "bypass" {
		q.decided(&qstate.layers[v.alias], "permit", v.aliasRule)
	}
	switch v.action {
	case "block":
		m.block(q, v.dnsbl)
		return true
	case "permit":
		q.decided(&qstate.layers[v.layer], v.action, v.rule)
		fallthrough
	case "":
		qstate.over = v.over
		return false
	}
	q.decided(&qstate.layers[v.layer], v.action, v.rule)
	switch {
	case v.action == actionNoAAAA:
		q.answer(noData(newDNSMessage(qstate.qinfo.qnameStr, RR_TYPE_A, RR_CLASS_IN, PKT_QR|PKT_RA), q.name))
	case v.safe.a == "nxdomain": // a server for DNS over HTTPS that the user blocks
		qstate.why = edeBlocked
		q.refuse()

	// Every CNAME redirect row is deferred to the post-resolution MODDONE pass: Unbound will not chase a CNAME handed to it
	// before (issue #149 / unbound #976). There the first pass plants the synthetic CNAME and asks for a restart, and pfB-DNS
	// answers that restart by asking Unbound for the target itself (Frontend.chaseCname; the cache store is a no-op there).
	// The first pass (plant + restart) and the second pass (fix DNSSEC + finish) are distinguished inside
	// safesearchCnameRedirect by the resolved answer.
	case v.safe.a == "cname":
		return q.event == MODULE_EVENT_MODDONE && safesearchCnameRedirect(q.id, qstate, q.qType, v.safe)

	default:
		rrType, rewrite := "A", v.safe.a
		if q.qType == RR_TYPE_AAAA {
			rrType, rewrite = "AAAA", v.safe.aaaa
		}
		msg := newDNSMessage(qstate.qinfo.qnameStr, q.qType, RR_CLASS_IN, PKT_QR|PKT_RA)
		if rewrite != "" {
			msg.answer = append(msg.answer, fmt.Sprintf("%s 300 IN %s %s", qstate.qinfo.qnameStr, rrType, rewrite))
		} else {
			noData(msg, q.name) // a row without IPv6 answers AAAA with NODATA (issue #4679): no address, not the real one
		}
		q.answer(msg)
	}
	return true
}

// config is what the layer l evaluates names by. A layer that is merged with others, so any but a Baseline that is alone, says what is
// permitted in it and how strong its blocks are (issue #6096).
func (m *pfbUnbound) config(l *queryLayer) evaluateConfig {
	cfg := m.evaluateCfg(l.snap).turnOff(l.off)
	if l.key != "" {
		cfg.merged, cfg.importantRules = true, true
	}
	return cfg
}

// actionNoAAAA is what a layer did when it answered an AAAA query with no address, for a name on No AAAA.
const actionNoAAAA = "noaaaa"

// fromFirewall is whether the firewall itself asked. It asks over plain DNS; an encrypted query from loopback is a client's, through a
// proxy on the firewall.
func fromFirewall(client, transport string) bool {
	return slices.Contains([]string{"127.0.0.1", "::1", "::ffff:127.0.0.1"}, client) && !slices.Contains([]string{"DoT", "DoH", "DoQ"}, transport)
}

// legacyControl is Python_control: TXT commands from pfSense's local IP; whether it answered the query.
// PFBL-03: DEPRECATED legacy DNS-TXT control transport. Inert unless the operator explicitly opts back in via
// python_control_legacy; DNSBL control is CLI-driven over the local privileged command file. This whole branch is
// deprecated and will be removed in a future release.
func (m *pfbUnbound) legacyControl(q *layerQuery) bool {
	settings := q.qstate.snap.settings
	// PFBL-03: accept the loopback address over either family (the old check was IPv4-only).
	if !settings.pythonControlLegacy || !settings.pythonControl || q.qType != RR_TYPE_TXT || !strings.HasPrefix(q.name, "python_control.") ||
		!fromFirewall(q.client, q.qstate.pfbTransport) {
		return false
	}
	// PFBL-03: route to the SINGLE shared handler (also used by the local privileged command channel) -- one
	// implementation of the grammar.
	controlRcd, controlMsg := m.pfbApplyControlCommand(strings.Split(q.name, "."))
	qReply := "python_control"
	if !controlRcd {
		if controlMsg == "" {
			controlMsg = fmt.Sprintf("Python_control: Command not authorized! [ %s ]", q.name)
		}
		qReply = "python_control_fail"
	}
	txtMsg := newDNSMessage(q.qstate.qinfo.qnameStr, RR_TYPE_TXT, RR_CLASS_IN, PKT_QR|PKT_RA)
	txtMsg.answer = append(txtMsg.answer, fmt.Sprintf("%s. 0 IN TXT \"%s\"", qReply, controlMsg))
	q.answer(txtMsg)
	return true
}

// blocks is whether l blocks names at all.
func (m *pfbUnbound) blocks(q *layerQuery, l *queryLayer) bool {
	if l.snap.policyID != "" {
		return !q.qstate.snap.settings.dnsblDisabled
	}
	return l.snap.settings.pythonBlacklist
}

// judged is whether l judges the name asked and its aliases. Not the name of a PTR query under 'in-addr.arpa', nor any by a Baseline that has nothing to say.
func (m *pfbUnbound) judged(q *layerQuery, l *queryLayer) bool {
	return !(q.qType == RR_TYPE_PTR && strings.HasSuffix(q.name, ".in-addr.arpa")) && (m.blocks(q, l) || l.snap.policyID != "" || l.key != "" && !l.snap.settings.dnsblDisabled)
}

// exactOnly is whether the query is for DS or DNSKEY of a name only an exact-match entry of l lists: those go to Unbound (issue #4606).
func (m *pfbUnbound) exactOnly(q *layerQuery, l *queryLayer) bool {
	return (q.qType == RR_TYPE_DS || q.qType == RR_TYPE_DNSKEY) && onlyExactEntryBlocks(q.name, getTld(q.qstate), l.snap, m.config(l))
}

// validates is whether l judges the aliases of the answer.
func (m *pfbUnbound) validates(q *layerQuery, l *queryLayer) bool {
	return l.snap.settings.pythonCname && l.off&FeatureCNAME == 0 && m.judged(q, l) && !m.exactOnly(q, l)
}

// aliases are the CNAME targets of the answer, none before there is one.
func (m *pfbUnbound) aliases(q *layerQuery) (names []string) {
	if q.qstate.returnMsg == nil {
		return nil
	}
	r := q.qstate.returnMsg.rep
	if r.anNumrrsets <= 1 {
		return nil
	}
	for i := range r.anNumrrsets {
		rr := r.rrsets[i]
		if rr.rk.typeStr != "CNAME" {
			continue
		}
		for j := range rr.entry.data.count {
			// #714 FIX #3: compare the is_unknown() sentinel BEFORE lowering it: convert_other returns the
			// literal "Unknown" on a decode failure, which lowered never equals it.
			if domain := convertOther(rr.entry.data.rrData[j]); domain != "Unknown" {
				names = append(names, pysem.Lower(domain))
			}
		}
	}
	return names
}

// judge is DNSBL Validation of one name by the layer at index, for every query type: the name asked, or an alias of its answer. A blocked
// name asked for a non-address type gets NODATA, or NXDOMAIN in the NXDOMAIN modes. v gets the alert. It is nil for a layer that does not
// judge the name.
func (m *pfbUnbound) judge(q *layerQuery, index int, qName string, v *verdict) *dnsblDecision {
	qstate, l := q.qstate, &q.qstate.layers[index]
	snap, isCNAME, blocks := l.snap, qName != q.name, m.blocks(q, l)
	if !m.judged(q, l) {
		return nil
	}
	cfg := m.config(l)
	if !isCNAME && m.exactOnly(q, l) {
		d := evaluateDomain(qName, qName, getTld(qstate), false, cfg, snap.containers())
		return &dnsblDecision{permit: d.permit, band: d.band, policyID: d.policyID}
	}

	// One coherent verdict per name in decisionDB: a block, OR an allow ("let Unbound resolve it" / whitelisted),
	// both memoized. issue #1074: a foreign-generation memo is stale, so the stamp, not mere presence, decides
	// validity.
	if dec, ok := m.decisionDB.get(l.key + qName); ok && dec.snapGen == snap.gen && dec.getDnsbl() != UNSET {
		dnsbl := dec.getDnsbl().(*dnsblDecision)
		if isCNAME && dnsbl.isFound && (!dnsbl.inWhitelist || lockedDomain(q.name, snap.lockDB)) {
			// Memo hit on the CNAME *target*: re-evaluate in the original QNAME's CNAME-chain context so the
			// original's whitelist (issue #3222) and temporary lock (issue #1508) still apply.
			return evaluateDomain(qName, q.name, getTldFromName(qName), true, cfg, snap.containers())
		}
		return dnsbl
	}
	// The original query's TLD comes from qstate; a CNAME target has its own TLD, so derive it from the target
	// being evaluated.
	tld := getTld(qstate)
	if isCNAME {
		tld = getTldFromName(qName)
	}
	dnsbl := evaluateDomain(qName, q.name, tld, isCNAME, cfg, snap.containers())

	// Memoize the verdict on the name's Decision, stamped with this query's generation. Not that of a listed CNAME target:
	// under its own name an allow would hold for whoever asks for it (bug #3775), under the name asked a block would
	// outlive the CNAME (issue #5932). Nor one with an alert that is not raised now, as DNSBL Control has DNSBL off.
	if !(isCNAME && dnsbl.isFound) && (blocks || dnsbl.idnAlert == nil) {
		decisionFor(m.decisionDB, l.key+qName, snap.gen).setDnsbl(dnsbl)
	}

	// ADR-08: a Confusable-mode ALERT (suspicious/flagged, or malicious with block disabled) does NOT block but is
	// surfaced once, here, on the fresh evaluation, in the same dnsbl.log shape as a block; a repeat query reuses the
	// cached decision and is not re-logged (issue #1349: block and alert stay exclusive after cache retirement).
	if blocks && dnsbl.idnAlert != nil && !(dnsbl.isFound && !dnsbl.inWhitelist) {
		v.alerts = append(v.alerts, nameAlert{qName, index, *dnsbl.idnAlert})
	}
	return dnsbl
}

// block answers the query with the block dnsbl, for the name asked also where a CNAME target is listed, and logs it.
func (m *pfbUnbound) block(q *layerQuery, dnsbl *dnsblDecision) {
	qstate := q.qstate
	qstate.by, qstate.over = decidedBy{}, nil // what decided before the aliases were known; the block has its own log
	// Do not store the synthetic block reply in Unbound's C message cache (#43): a cached block is served ahead
	// of this module, so repeat queries would skip operate() and the feed-attributed logger, and a name removed
	// from a list would keep blocking until the TTL.
	qstate.noCacheStore = 1
	qstate.why = edeBlocked
	// issue #31: NXDOMAIN block shape ("3" logged / "4" silent): a bare NXDOMAIN rcode with NO answer records; still attributed and
	// logged (get_details_dnsbl drops the row for log type 4).
	if dnsbl.nxdomain {
		q.refuse()
	} else {
		msg := newDNSMessage(qstate.qinfo.qnameStr, q.qType, RR_CLASS_IN, PKT_QR|PKT_RA)
		if dnsbl.logType != "5" && dnsbl.logType != "6" {
			if q.qType == RR_TYPE_A || q.qType == RR_TYPE_ANY {
				msg.answer = append(msg.answer, fmt.Sprintf("%s. 3600 IN A 0.0.0.0", q.name))
			}
			if q.qType == RR_TYPE_AAAA || q.qType == RR_TYPE_ANY {
				msg.answer = append(msg.answer, fmt.Sprintf("%s. 3600 IN AAAA ::", q.name))
			}
		}
		if len(msg.answer) == 0 {
			noData(msg, q.name)
		} else {
			qstate.why = edeForged
		}
		if q.answer(msg); qstate.extState[q.id] == MODULE_ERROR {
			return
		}
	}
	m.getDetailsDnsbl("dnsbl", nil, qstate, &logKwargs{pfbAddr: &q.client}, dnsbl, qstate.snap.groupEpochs[[2]string{dnsbl.groupOwner, dnsbl.groupOrigin}])
}
