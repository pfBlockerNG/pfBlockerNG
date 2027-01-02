// Go translation of src/usr/local/pkg/pfblockerng/pfb_unbound.py, the matcher's data model and lookups:
// BuildResult, _snapshot_gen, Snapshot and containers (4525-4677); _top1m_listed (5571-5574);
// iter_domain_suffixes .. with the whiteDB entry helpers (6829-6970); DnsblDecision, UNSET,
// Decision, _decision_for, _LruCache, the PRIO_* bands and _block_entry_band (6971-7127); whitelist_lookup_band
// (7264-7289); evaluate_noaaaa (7778-7781).
//
// Python dict payloads become the structs below; a key Python reads with .get(key, default) keeps a has* flag so
// "absent" stays distinct from the zero value. A Python dict whose iteration order reaches a decision (the regex
// DBs: the first matching rule wins) is a regexDB, which keeps insertion order.
package decider

import (
	"cmp"
	"container/list"
	"iter"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// ADR-07: the precedence scale. Highest wins; a block wins iff block_prio > allow_prio (no ties: a block is odd, an allow even).
// The user's rules outrank every feed's, and the blocks of the settings (TLD Allow, IDN Blocking) come between the two
// (issue #5943). A snapshot file written before that has the user's rules at 5 and 6: its allows still outrank the settings, and its blocks tie.
const (
	PRIO_FEED_BLOCK           = 1
	PRIO_FEED_ALLOW           = 2
	PRIO_FEED_BLOCK_IMPORTANT = 3
	PRIO_FEED_ALLOW_IMPORTANT = 4
	PRIO_SETTING_BLOCK        = 5
	PRIO_USER_BLOCK           = 7
	PRIO_USER_ALLOW           = 8
)

func blockPriority(important, user bool) int {
	if user {
		return PRIO_USER_BLOCK
	}
	if important {
		return PRIO_FEED_BLOCK_IMPORTANT
	}
	return PRIO_FEED_BLOCK
}

func allowPriority(important, user bool) int {
	if user {
		return PRIO_USER_ALLOW
	}
	if important {
		return PRIO_FEED_ALLOW_IMPORTANT
	}
	return PRIO_FEED_ALLOW
}

// blockEntry is a dataDB / zoneDB payload: {"log", "index", "important", "band"} plus, for a zone,
// "group_owner", "group_origin", "top1m", "top1m_fallback" and, for a '.host^' zone, "apex".
type blockEntry struct {
	log                           string
	index                         int
	important                     bool
	band                          int
	groupOwner, groupOrigin       string
	hasGroupOwner, hasGroupOrigin bool
	// top1m is the one immutable name set every zone of a TOP1M-filtered Group shares.
	top1m         map[string]struct{}
	hasTop1m      bool
	top1mHashes   *nameHashes // in a loaded snapshot, where the set is instead of in top1m
	top1mFallback *blockEntry // nil = Python None
	// subdomainsOnly marks a '.host^' zone (issue #4284), whose apex is the next entry in rank: zoneEntryFor
	// resolves it for the key itself. nil (Python's "apex": False) when there is none.
	subdomainsOnly bool
	denyAllow      []string
	apex           *blockEntry // next candidate when this one declines the name
	// regex marks a dataDB entry a regex rule was folded into, alone or with exact lines.
	regex bool
}

func blockEntryBand(entry *blockEntry) int {
	return entry.band
}

// whiteEntry is a whiteDB value: a Python bare bool (legacy, the bool is the wildcard flag) or
// {"wildcard", "important", "band"[, "index"]}.
type whiteEntry struct {
	legacy    bool
	wildcard  bool
	important bool
	band      int
	hasBand   bool
	index     int
	hasIndex  bool
	// wildcardBand is, on an entry without the wildcard flag, the band of a weaker wildcard allow of the same name, which the names below
	// still have (issue #4107); 0 when there is none.
	wildcardBand int
}

type feedGroup struct{ feed, group string }

// rejectTally is Python's RejectTally: (feed, group) -> bucket -> count.
type rejectTally map[[2]string]map[string]int

// regexEntry is a regexDB / allowRegexDB / userRegexDB / userAllowRegexDB payload. Every builder sets group_owner
// and group_origin, so Python's .get(key, "") reads need no has* flag.
type regexEntry struct {
	denyAllow   []string
	re          *regexp.Regexp
	mask        *nameMask // instead of re, of an Adblock rule with an asterisk
	important   bool
	band        int
	groupOwner  string
	groupOrigin string
	log         string // the Logging of its group, which it is reported under; "" for a rule reported as DNSBL_Regex, with the global Logging
}

// text is the rule as the snapshot's file holds it: only an expression begins with the flags it is served with.
func (e *regexEntry) text() string {
	if e.mask != nil {
		return e.mask.text
	}
	return e.re.String()
}

// report is the Logging of a rule that blocks, and the group that the logs and Reports name.
func (e *regexEntry) report(builtinLogFlag string) (log, group string) {
	if e.log == "" {
		return builtinLogFlag, "DNSBL_Regex" // issue #3291
	}
	return e.log, e.groupOwner
}

// regexDB is an insertion-ordered dict[str, regexEntry]; re-assigning a key keeps its position, as in Python.
// A nil *regexDB is an empty dict.
type regexDB struct {
	names     []string
	byName    map[string]*regexEntry
	order     map[string]int
	domains   map[string][]string // hostname masks and suffix-anchored regexes, by domain anchor
	unindexed []string
}

func regexEntryAnchor(entry *regexEntry) string {
	if entry == nil {
		return ""
	}
	if entry.mask != nil {
		if len(entry.mask.pieces) == 1 {
			return entry.mask.pieces[0]
		}
		return ""
	}
	if entry.re != nil {
		return regexSuffixAnchor(entry.re.String())
	}
	return ""
}

func removeName(names []string, target string) []string {
	idx := slices.Index(names, target)
	if idx < 0 {
		return names
	}
	return slices.Delete(names, idx, idx+1)
}

func insertOrdered(names []string, name string, order map[string]int) []string {
	pos := order[name]
	idx, _ := slices.BinarySearchFunc(names, pos, func(existing string, target int) int {
		return cmp.Compare(order[existing], target)
	})
	return slices.Insert(names, idx, name)
}

func (d *regexDB) set(name string, entry *regexEntry) {
	if d.byName == nil {
		d.byName = map[string]*regexEntry{}
		d.order = map[string]int{}
	}
	anchor := regexEntryAnchor(entry)
	if old, ok := d.byName[name]; !ok {
		if anchor != "" {
			if d.domains == nil {
				d.domains = map[string][]string{}
				d.unindexed = slices.Clone(d.names)
			}
			d.domains[anchor] = append(d.domains[anchor], name)
		} else if d.domains != nil {
			d.unindexed = append(d.unindexed, name)
		}
		d.order[name] = len(d.names)
		d.names = append(d.names, name)
	} else if oldAnchor := regexEntryAnchor(old); oldAnchor != anchor {
		if d.domains != nil {
			if oldAnchor != "" {
				if kept := removeName(d.domains[oldAnchor], name); len(kept) == 0 {
					delete(d.domains, oldAnchor)
				} else {
					d.domains[oldAnchor] = kept
				}
			} else {
				d.unindexed = removeName(d.unindexed, name)
			}
			if anchor != "" {
				d.domains[anchor] = insertOrdered(d.domains[anchor], name, d.order)
			} else if len(d.domains) == 0 {
				d.domains = nil
				d.unindexed = nil
			} else {
				d.unindexed = insertOrdered(d.unindexed, name, d.order)
			}
		} else if anchor != "" {
			d.domains = map[string][]string{}
			d.unindexed = make([]string, 0, len(d.names)-1)
			for _, n := range d.names {
				if n != name {
					d.unindexed = append(d.unindexed, n)
				}
			}
			d.domains[anchor] = append(d.domains[anchor], name)
		}
	}
	d.byName[name] = entry
}

func (d *regexDB) get(name string) (*regexEntry, bool) {
	if d == nil {
		return nil, false
	}
	entry, ok := d.byName[name]
	return entry, ok
}

func (d *regexDB) len() int {
	if d == nil {
		return 0
	}
	return len(d.names)
}

func (d *regexDB) items() iter.Seq2[string, *regexEntry] {
	return func(yield func(string, *regexEntry) bool) {
		if d == nil {
			return
		}
		for _, name := range d.names {
			if !yield(name, d.byName[name]) {
				return
			}
		}
	}
}

// safeSearchEntry is a safeSearchDB value: the two rewrites, or "cname" and the target; and dnsbl.SafeSearch's List.
type safeSearchEntry struct{ a, aaaa, list string }

// buildResult is the structure-set build() returns. Every dict is fresh (no global is mutated), so the result is
// safe to swap in later.
type buildResult struct {
	dataDB           map[string]*blockEntry
	zoneDB           map[string]*blockEntry
	feedGroupIndexDB map[int]feedGroup
	whiteDB          map[string]whiteEntry
	// top1m is the build's TOP1M set, nil without one; top1mSpared the exact entries it took out of dataDB.
	top1m            map[string]struct{}
	top1mSpared      map[string]*blockEntry
	counts           int
	userRegexDB      *regexDB
	userAllowRegexDB *regexDB
	regexDB          *regexDB
	allowRegexDB     *regexDB
	importantRules   bool
	regexCount       int
	rejects          rejectTally
	pslRules         pslRules
	// issue #3291: the effective global DNSBL mechanism's logging flag for built-in blocks; issue #3539: "0"
	// (Null Blocking, logged) is the fail-safe.
	builtinLogFlag string
}

func newBuildResult() *buildResult {
	return &buildResult{
		dataDB:           map[string]*blockEntry{},
		zoneDB:           map[string]*blockEntry{},
		feedGroupIndexDB: map[int]feedGroup{},
		whiteDB:          map[string]whiteEntry{},
		userRegexDB:      &regexDB{},
		userAllowRegexDB: &regexDB{},
		regexDB:          &regexDB{},
		allowRegexDB:     &regexDB{},
		rejects:          rejectTally{},
		builtinLogFlag:   "0",
	}
}

// issue #1074: every built snapshot gets a unique, monotonically advancing generation (Python
// itertools.count(1)), so a decisionDB memo can be tied to the snapshot that produced it.
var snapshotGen atomic.Int64

// snapshot is ADR-10's immutable bundle of every matcher stratum a DNS query reads. It is published once through an
// atomic.Pointer[snapshot] and a query Loads it once; nothing in it is written after the Store, so a swap can never
// show a query a torn mix of two generations.
//
// safeSearchDB, gpListDB, gpNetDB and settings are the owner's 2026-11-09 snapshot rule: Python keeps
// them as module globals, here they swap with the snapshot. settings is an immutable copy of the config a decision
// reads.
type snapshot struct {
	dataDB           map[string]*blockEntry
	zoneDB           map[string]*blockEntry
	whiteDB          map[string]whiteEntry
	lockDB           map[string]bool // the temporary locks (true) and unlocks (false) Core holds; nil without a lock (issue #1508)
	regexDB          *regexDB
	allowRegexDB     *regexDB
	userRegexDB      *regexDB
	userAllowRegexDB *regexDB
	feedGroupIndexDB map[int]feedGroup
	importantRules   bool
	counts           int
	regexCount       int
	rejects          rejectTally
	groupEpochs      map[[2]string]string
	pslRules         pslRules
	// layers are what each Group Policy decides, by its ID, nil for one that bypasses all; only Baseline's snapshot has them.
	layers  map[string]*snapshot
	clients []byte // Policies.Clients
	// policyID is the Group Policy whose layer this is, "" for Baseline; off is what it switches off in the layers after it.
	policyID string
	off      Features
	// ownWhiteDB is whiteDB without the temporary unlocks: the layer's Permits.
	ownWhiteDB  map[string]whiteEntry
	top1m       map[string]struct{}    // the build's TOP1M set: in a policy's layer, names it permits
	top1mSpared map[string]*blockEntry // the exact entries the TOP1M set took out of dataDB
	// hashes has the block, allow and TOP1M names of a snapshot file, whose tables by name then hold only the temporary unlocks; nil in a
	// snapshot that was built, not loaded.
	hashes *nameHashes
	// tldAllowBuilt and idnCnameBuilt are the settings the snapshot file was built with, which compose serves; nil: the file does not say.
	tldAllowBuilt *fileTLDAllow
	idnCnameBuilt *fileIDNCname
	// Python None marks hand-built legacy fixtures; runtime swaps always capture a tuple (empty included).
	tldAllowRoots     []string
	hasTldAllowRoots  bool
	pslIncludePrivate bool
	pslAllowPrivate   bool
	// issue #2371: feed-at-suffix PSL policy per PSL section; "honor" keeps hand-built legacy fixtures
	// decision-identical.
	pslFeedPrivatePolicy string
	pslFeedIcannPolicy   string
	builtinLogFlag       string
	// gen identifies this snapshot for decisionDB memo stamping; newSnapshot assigns it.
	gen int64

	noAAAADB     map[string]bool // Python values are the wildcard flag
	safeSearchDB map[string]safeSearchEntry
	// freshSafeSearch marks a reload's safeSearchDB as read for it (the Core input: SafeSearch is Core's data): the swap
	// keeps it, nil when the file was not read, instead of the live one.
	freshSafeSearch bool
	gpListDB        map[string]int
	gpNetDB         []netip.Prefix
	gpConfigured    map[string]int // the settings' own gpListDB, which control commands leave as it is (Held)
	settings        *pfbSettings

	// carryRuntime marks a snapshot a reload built from the files: safeSearchDB, gpListDB and gpNetDB are runtime
	// state in Python (module globals a swap never touches), so rebuildAndSwap gives it the live snapshot's tables when it
	// stores it. A builder that fills them itself (init, a test) leaves it false.
	carryRuntime bool

	// dnsblUnbuilt is why init's snapshot has no DNSBL build (no settings, or no snapshot file that loads): nil for a
	// built one. A reload builds a fresh snapshot, so only a swap that builds ends it; a control edit copies it.
	dnsblUnbuilt *reason.Reason
	stale        *reason.Reason // why this is the snapshot before the current file (openBase); nil for the current one
	refuse       bool           // dnsblUnbuilt though there were snapshots, or for want of settings: clients get SERVFAIL, not an unfiltered answer
}

// newSnapshot returns a snapshot with Python's dataclass defaults and fresh writable dicts; the builder fills it in
// before publishing it.
func newSnapshot() *snapshot {
	return &snapshot{
		dataDB:               map[string]*blockEntry{},
		zoneDB:               map[string]*blockEntry{},
		whiteDB:              map[string]whiteEntry{},
		regexDB:              &regexDB{},
		allowRegexDB:         &regexDB{},
		userRegexDB:          &regexDB{},
		userAllowRegexDB:     &regexDB{},
		feedGroupIndexDB:     map[int]feedGroup{},
		rejects:              rejectTally{},
		groupEpochs:          map[[2]string]string{},
		pslIncludePrivate:    true,
		pslFeedPrivatePolicy: "honor",
		pslFeedIcannPolicy:   "honor",
		builtinLogFlag:       "0",
		gen:                  snapshotGen.Add(1),
		noAAAADB:             map[string]bool{},
		safeSearchDB:         map[string]safeSearchEntry{},
		gpListDB:             map[string]int{},
	}
}

// matcherContainers is the per-query "containers" dict evaluate_domain reads, with Python's legacy keys as fields.
type matcherContainers struct {
	dataDB               map[string]*blockEntry
	zoneDB               map[string]*blockEntry
	whiteDB              map[string]whiteEntry
	lockDB               map[string]bool
	regexDB              *regexDB
	allowRegexDB         *regexDB
	userRegexDB          *regexDB
	userAllowRegexDB     *regexDB
	feedGroupIndexDB     map[int]feedGroup
	pslRules             pslRules
	tldAllowRoots        []string
	pslIncludePrivate    bool
	pslAllowPrivate      bool
	pslFeedPrivatePolicy string
	pslFeedIcannPolicy   string
	top1m                map[string]struct{}
	ownWhiteDB           map[string]whiteEntry
	hashes               *nameHashes
}

func (s *snapshot) containers() matcherContainers {
	return matcherContainers{
		dataDB:               s.dataDB,
		zoneDB:               s.zoneDB,
		whiteDB:              s.whiteDB,
		lockDB:               s.lockDB,
		regexDB:              s.regexDB,
		allowRegexDB:         s.allowRegexDB,
		userRegexDB:          s.userRegexDB,
		userAllowRegexDB:     s.userAllowRegexDB,
		feedGroupIndexDB:     s.feedGroupIndexDB,
		pslRules:             s.pslRules,
		tldAllowRoots:        s.tldAllowRoots,
		pslIncludePrivate:    s.pslIncludePrivate,
		pslAllowPrivate:      s.pslAllowPrivate,
		pslFeedPrivatePolicy: s.pslFeedPrivatePolicy,
		pslFeedIcannPolicy:   s.pslFeedIcannPolicy,
		top1m:                s.top1m,
		ownWhiteDB:           s.ownWhiteDB,
		hashes:               s.hashes,
	}
}

// dnsblDecision is Python's DnsblDecision. Python's Any-typed log_type is False when nothing matched; it is "" here,
// since every reader compares it against the "0".."6" flag strings.
type dnsblDecision struct {
	isFound      bool
	inWhitelist  bool
	nullBlocking bool
	// issue #31: NXDOMAIN block shape (log_type "3"/"4"), distinct from null_blocking (0.0.0.0/::) and VIP.
	nxdomain bool
	logType  string
	bType    string
	pType    string
	feed     string
	group    string
	bEval    string
	// ADR-08: a Confusable-mode ALERT does not block but must be surfaced; nil = Python None.
	idnAlert    *idnAlert
	groupOwner  string
	groupOrigin string
	// band is that of the block or the permit which the layer decides by, 0 where it says nothing.
	band int
	// blockBand is that of the block found, also of one that an allow lifts.
	blockBand int
	// permit is what permits the name in a policy's layer, or by a rule of the user in a Baseline after policies, "" for nothing.
	permit string
	// allow is what lifts the block where permit does not.
	allow allowRule
	// temporary is "unlock" where a temporary unlock lifts the block, and "lock" where a lock takes away what would allow the name.
	temporary string
	// lock is the domain of the temporary lock that covers the name, or the name asked; "" for none.
	lock string
	// policyID is the policy whose layer it is, "" for Baseline.
	policyID string
}

// idnAlert is the (feed, group, b_eval) tuple of an ADR-08 alert.
type idnAlert struct{ feed, group, bEval, policyID string }

type unsetType struct{ _ byte } // non-zero size, so every &unsetType{} would still be one distinct pointer

// UNSET marks a Decision axis that has not been evaluated yet, distinct from an evaluated allow / no-match.
var UNSET any = &unsetType{}

// decision is the single per-domain verdict across every axis operate() decides, filled lazily and cached in
// decisionDB. Python mutates the axes under the GIL; here each axis is guarded by mu, so concurrent queries that
// share a memo are race-free. snapGen is immutable.
type decision struct {
	mu         sync.Mutex
	dnsbl      any // *dnsblDecision once evaluated
	noaaaa     any // bool (AAAA only): true = block, false = allow
	safesearch any // the matched safeSearchDB entry, or nil = no match
	// issue #1074: snapshot.gen this Decision was computed against. 0 (no real generation) never matches.
	snapGen int64
}

func newDecision(snapGen int64) *decision {
	return &decision{dnsbl: UNSET, noaaaa: UNSET, safesearch: UNSET, snapGen: snapGen}
}

func (d *decision) getDnsbl() any {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dnsbl
}

func (d *decision) setDnsbl(v any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dnsbl = v
}

func (d *decision) getNoaaaa() any {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.noaaaa
}

func (d *decision) setNoaaaa(v any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.noaaaa = v
}

func (d *decision) getSafesearch() any {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.safesearch
}

func (d *decision) setSafesearch(v any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.safesearch = v
}

// decisionFor gets or creates the one decision entry for a name; the caller fills the axes. issue #1074: a memo is
// only valid for the generation that produced it, so a foreign-generation entry is replaced, never extended.
func decisionFor(decisionDB *lruCache[*decision], name string, snapGen int64) *decision {
	dec, ok := decisionDB.get(name)
	if ok && dec.snapGen > snapGen {
		// An older-generation straggler neither evicts the newer entry nor extends it: it writes into a throwaway
		// decision no reader will ever see (gen advances monotonically, so its verdict can never become current).
		return newDecision(snapGen)
	}
	if !ok || dec.snapGen != snapGen {
		dec = newDecision(snapGen)
		decisionDB.set(name, dec)
	}
	return dec
}

type lruItem[V any] struct {
	key   string
	value V
}

// lruCache is the bounded, LRU-evicting store for decisionDB: get and set bump recency, and past bound() the
// least-recently-used entry is evicted. Python locks only when threaded; an uncontended sync.Mutex costs nothing, so
// every operation takes it.
type lruCache[V any] struct {
	mu      sync.Mutex
	maxsize int
	items   map[string]*list.Element // Value is *lruItem[V]
	order   *list.List               // front = least recently used
}

// decisionDBMaxDefault is the decision cache's size when none is configured, and its bound for a maximum of 0 or below.
const decisionDBMaxDefault = 10000

// bound is the most entries the cache holds; the caller holds c.mu.
func (c *lruCache[V]) bound() int {
	if c.maxsize > 0 {
		return c.maxsize
	}
	return decisionDBMaxDefault
}

func newLruCache[V any](maxsize int) *lruCache[V] {
	return &lruCache[V]{maxsize: maxsize, items: map[string]*list.Element{}, order: list.New()}
}

func (c *lruCache[V]) get(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.items[key]
	if !ok {
		var zero V
		return zero, false
	}
	c.order.MoveToBack(element)
	return element.Value.(*lruItem[V]).value, true
}

func (c *lruCache[V]) set(key string, value V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.items[key]; ok {
		element.Value.(*lruItem[V]).value = value
		c.order.MoveToBack(element)
	} else {
		c.items[key] = c.order.PushBack(&lruItem[V]{key: key, value: value})
	}
	if len(c.items) > c.bound() {
		oldest := c.order.Front()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*lruItem[V]).key)
	}
}

func (c *lruCache[V]) contains(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.items[key]
	return ok
}

// delete reports whether key was present; Python's `del cache[key]` raises KeyError instead.
func (c *lruCache[V]) delete(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.items[key]
	if ok {
		c.order.Remove(element)
		delete(c.items, key)
	}
	return ok
}

func (c *lruCache[V]) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *lruCache[V]) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.items)
	c.order.Init()
}

// setMaxsize stands in for Python's `decisionDB.maxsize = n`; it evicts nothing until the next set.
func (c *lruCache[V]) setMaxsize(maxsize int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxsize = maxsize
}

// resize is setMaxsize evicting the least recently used entries past the new bound at once, as a Core settings swap
// that shrinks the cache needs: a set evicts one entry only, so a cache filled past the bound would stay past it.
func (c *lruCache[V]) resize(maxsize int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxsize = maxsize
	for len(c.items) > c.bound() {
		oldest := c.order.Front()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*lruItem[V]).key)
	}
}

// top1mListed reports whether TOP1M names name: the listed domain itself or its www. form, never a deeper
// subdomain (#1542).
func top1mListed(name string, top1m map[string]struct{}) bool {
	if _, ok := top1m[name]; ok {
		return true
	}
	rest, found := strings.CutPrefix(name, "www.")
	if !found {
		return false
	}
	_, ok := top1m[rest]
	return ok
}

// dropFirstLabel is Python's q.split(".", 1)[-1]: everything after the first dot, or q itself when it has none.
func dropFirstLabel(q string) string {
	if _, rest, found := strings.Cut(q, "."); found {
		return rest
	}
	return q
}

func iterDomainSuffixes(name string) iter.Seq[string] {
	return func(yield func(string) bool) {
		q := name
		for range strings.Count(name, ".") + 1 {
			if !yield(q) {
				return
			}
			q = dropFirstLabel(q)
		}
	}
}

// zoneEntryFor is the zone payload at key that blocks qName (issue #3648): a key won by a TOP1M-filtered
// Group yields, for a name TOP1M lists, to the key's best unfiltered entry, or blocks nothing (nil) when there is none.
// An entry can also yield to the next ranked rule at its apex or when its $denyallow excludes the query.
func zoneEntryFor(qName, key string, entry *blockEntry, top1mOff bool) *blockEntry {
	for entry != nil {
		if !top1mOff && entry.hasTop1m && (top1mListed(qName, entry.top1m) || entry.top1mHashes.top1mLists(qName)) {
			entry = entry.top1mFallback
		} else if key == qName && entry.subdomainsOnly || denyAllowExcludes(qName, entry.denyAllow) {
			entry = entry.apex
		} else {
			return entry
		}
	}
	return nil
}

// zoneMatch returns the matching zone key and its payload; a nil payload is Python's (None, None).
func zoneMatch(qName string, zoneDB map[string]*blockEntry, hashes *nameHashes, top1mOff bool) (string, *blockEntry) {
	for q := range iterDomainSuffixes(qName) {
		if entry := cmp.Or(zoneDB[q], hashes.zoneEntry(q)); entry != nil {
			if entry = zoneEntryFor(qName, q, entry, top1mOff); entry != nil {
				return q, entry
			}
		}
	}
	return "", nil
}

// findNoaaaaWildcardParent walks the parents only (never qName itself), down to the last label, as an entry can be '.lan'; a false value is falsy.
func findNoaaaaWildcardParent(qName string, noaaaaDB map[string]bool) (string, bool) {
	q := qName
	for range strings.Count(qName, ".") {
		q = dropFirstLabel(q)
		if noaaaaDB[q] {
			return q, true
		}
	}
	return "", false
}

// whiteEntryWildcard is the wildcard flag of a whiteDB value, tolerant of both shapes: a bare bool IS the flag.
func whiteEntryWildcard(e whiteEntry) bool {
	return e.wildcard
}

// whiteEntryImportant is the sovereignty flag; a bare-bool legacy entry is never important.
func whiteEntryImportant(e whiteEntry) bool {
	return !e.legacy && e.important
}

// whiteEntryBand is the numeric band: an explicit band, else derived from important (a user allow); a
// bare-bool legacy entry is a feed allow, band 2.
func whiteEntryBand(e whiteEntry) int {
	if e.legacy {
		return PRIO_FEED_ALLOW
	}
	if e.hasBand {
		return e.band
	}
	if e.important {
		return PRIO_USER_ALLOW
	}
	return PRIO_FEED_ALLOW
}

// whiteEntryBelowBand is the band the entry gives the names below its key; 0 for none.
func whiteEntryBelowBand(e whiteEntry) int {
	if whiteEntryWildcard(e) {
		return whiteEntryBand(e)
	}
	return e.wildcardBand
}

// whiteWidenEntry is the collision merge of two allows of one name: any important, and the max band for the name and for the names below
// it, each on its own (issue #4107). It drops the feed index.
func whiteWidenEntry(existing, newEntry whiteEntry) whiteEntry {
	merged := whiteEntry{
		important: whiteEntryImportant(existing) || whiteEntryImportant(newEntry),
		band:      max(whiteEntryBand(existing), whiteEntryBand(newEntry)),
		hasBand:   true,
	}
	if below := max(whiteEntryBelowBand(existing), whiteEntryBelowBand(newEntry)); below == merged.band {
		merged.wildcard = true
	} else {
		merged.wildcardBand = below
	}
	return merged
}

// whiteAdd puts an allow of domain in whiteDB, merged with the one that is there.
func whiteAdd(whiteDB map[string]whiteEntry, domain string, entry whiteEntry) {
	if existing, found := whiteDB[domain]; found {
		entry = whiteWidenEntry(existing, entry)
	}
	whiteDB[domain] = entry
}

// lockedDomain reports whether a temporary lock covers name: the closest entry that reaches name is a lock (issue #1508).
// lockDB holds the temporary locks (true), which reach the names below them, and unlocks (false), which reach only
// themselves and their www.
func lockedDomain(name string, lockDB map[string]bool) bool { return lockOf(name, lockDB) != "" }

// lockOf is the domain of the temporary lock that covers name, "" for none.
func lockOf(name string, lockDB map[string]bool) string {
	if len(lockDB) == 0 {
		return ""
	}
	for q := range iterDomainSuffixes(name) {
		if lock, ok := lockDB[q]; ok && lock {
			return q
		} else if ok && (q == name || name == "www."+q) {
			return ""
		}
	}
	return ""
}

func resolveFeedGroup(index int, feedGroupIndexDB map[int]feedGroup) (string, string) {
	if fg, ok := feedGroupIndexDB[index]; ok {
		return fg.feed, fg.group
	}
	return "Unknown", "Unknown"
}

// whiteRule is the highest allow band of whiteDB and hashes together that matches name (exact, www.-strip, then the wildcard
// suffix walk up to the TLD); 0 if none matches. All matching entries compete, so an exact feed allow cannot hide
// a higher-band user wildcard (#3648). The string is the entry that has the band, with a leading dot when it has that band for the names below
// it too; the closest one when several do.
func whiteRule(name string, whiteDB map[string]whiteEntry, hashes *nameHashes) (int, string) {
	best, rule := 0, ""
	take := func(key string, exact bool) {
		entry, ok := hashes.allow(key)
		if added, found := whiteDB[key]; found && ok {
			entry = whiteWidenEntry(entry, added)
		} else if found {
			entry = added
		} else if !ok {
			return
		}
		below := whiteEntryBelowBand(entry)
		band := below
		if exact {
			band = whiteEntryBand(entry)
		}
		if band > best {
			best, rule = band, key
			if band == below {
				rule = "." + key
			}
		}
	}
	take(name, true)
	if rest, found := strings.CutPrefix(name, "www."); found {
		take(rest, true)
	}
	for q := range iterDomainSuffixes(dropFirstLabel(name)) {
		take(q, false)
	}
	return best, rule
}

func evaluateNoaaaa(qName string, noaaaaDB map[string]bool) bool {
	if _, ok := noaaaaDB[qName]; ok {
		return true
	}
	_, ok := findNoaaaaWildcardParent(qName, noaaaaDB)
	return ok
}
