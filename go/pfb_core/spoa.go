package main

import (
	"bufio"
	"context"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/unixsock"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// ipMatch is the attribution metadata stored per prefix in pfb-core's SPOA radix tree.
type ipMatch struct {
	Alias  string
	Feed   string
	Action string
}

type spoaSnapshot struct {
	global     *spoa.RadixTree[ipMatch]
	byAlias    map[string]*spoa.RadixTree[ipMatch]
	kept       map[string]*spoa.RadixTree[ipMatch] // as byAlias, of the lists alone that no temporary unlock lifts
	permits    *spoa.RadixTree[ipMatch]            // what the firewall has of the Permit aliases that no Deny list blocks (#6786)
	permitCS   bool                                // nor CrowdSec's decisions
	generation uint64
	loadedAt   time.Time
	aliases    []string
	entriesV4  int
	entriesV6  int
	lists      bool   // the settings had the lists on: the tree is theirs
	complete   bool   // every list asked for could be read
	filter     string // the settings' alias filter the tree was built with, as wantedLists keys it
}

// spoaEngine is Core's one HAProxy SPOA listener's handler (#4303): it answers from pfBlockerNG's IP lists (hot-swapped on
// updates and settings changes) while settings/spoa has them on (#4454), and from CrowdSec while crowdSec is set and answers.
type spoaEngine struct {
	ctx      context.Context // what the listener serves under: Core's run
	dbDir    string
	store    *settings.Store                                                                                            // nil: the lists stay off
	crowdSec func(ctx context.Context, ip netip.Addr, msg spoa.Message, listsBan, permitted bool) ([]spoa.Action, bool) // nil: no CrowdSec
	holes    *ipHoles                                                                                                   // the temporary IP unlocks, and the store that holds the Permit sets; nil: there are none of either
	logf     func(string, ...any)

	reloadMu sync.Mutex
	gen      uint64
	snap     atomic.Pointer[spoaSnapshot]

	srvMu   sync.Mutex
	listen  string       // the address served; "" for none
	srv     *spoa.Server // nil: none
	stopSrv func()       // stops srv and waits for it
	refusal string       // the Outpost's refusal last logged
	own     *spoaSocket  // nil: the Outpost hands over the listener
	fault   string       // why own is not listened on though SPOA is on; "" while it is, or SPOA is off

	hitsMu  sync.Mutex
	byAlias map[string]uint64
	byFeed  map[string]uint64
}

// spoaSocket is the Unix socket Core listens on itself where no Outpost hands it a listener (#5093).
type spoaSocket struct {
	path string // "": none was given
	gid  int    // the group that may connect; -1: none
}

// spoaMaxFrame takes the frames of the snippet's tune.bufsize 65536, which carry a request body of up to 51,200 bytes (#4767).
const spoaMaxFrame = 65536

func newSPOAEngine(ctx context.Context, dbDir string, store *settings.Store, logf func(string, ...any)) *spoaEngine {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	e := &spoaEngine{
		ctx:     ctx,
		dbDir:   dbDir,
		store:   store,
		logf:    logf,
		byAlias: map[string]uint64{},
		byFeed:  map[string]uint64{},
	}
	e.snap.Store(&spoaSnapshot{
		global:  spoa.NewRadixBuilder[ipMatch]().Build(),
		byAlias: map[string]*spoa.RadixTree[ipMatch]{},
	})
	if store != nil { // the lists follow the settings Core holds, whoever read them (#4454); a watcher must not block
		store.Watch(func() { go contain.Do(e.logf, "SPOA's lists", func() { e.follow() }) })
	}
	return e
}

// listMatch is what the list stem of the deny folder says of an address: update.IPSets names a group's list <group>.<feed>_v4 or _v6. A set
// Core builds itself has no group: a continent's list is its alias's name, DNSBLIP's is not.
func listMatch(stem string) ipMatch {
	group, list, grouped := strings.Cut(stem, ".")
	if !grouped {
		return ipMatch{Alias: "pfB_" + strings.TrimPrefix(stem, "pfB_"), Feed: stem, Action: "deny"}
	}
	i := max(strings.LastIndexByte(list, '_'), 0)
	return ipMatch{Alias: "pfB_" + group + list[i:], Feed: list[:i], Action: "deny"}
}

// wantedLists is what settings/spoa asks for: whether the lists are answered from, and the alias filter (empty: every deny
// alias); filter is the set's key, sorted. No list answers while pfBlockerNG is off, though the lists' files
// stay (#6815).
func (e *spoaEngine) wantedLists() (lists bool, aliases map[string]bool, filter string) {
	aliases = map[string]bool{}
	if e.store == nil {
		return false, aliases, ""
	}
	values, err := e.store.GetClear("spoa")
	if err != nil {
		return false, aliases, ""
	}
	ingest, _ := e.store.GetClear("ingest") // nil when they are not initialized: the package is not off
	lists = values["enabled"] == true && ingest["packageDisabled"] != true
	csv, _ := values["aliases"].(string)
	aliases = namesOf(csv)
	return lists, aliases, strings.Join(slices.Sorted(maps.Keys(aliases)), ",")
}

// Reload reads the lists under dbDir again, as at startup, after an Update or on ReloadSPOA, and publishes their tree; nil: none was published, as the lists are off and were off until now, or as a list
// could not be read and the last tree stays.
func (e *spoaEngine) Reload() *spoaSnapshot { return e.apply(true) }

// follow publishes the tree the settings ask for once they changed the lists' switch or alias filter (#4454); nil: nothing was rebuilt. Core's own
// listener follows them next.
func (e *spoaEngine) follow() *spoaSnapshot {
	defer e.listenOwn()
	s := e.apply(false)
	if s != nil {
		e.logf("spoa follows the settings: lists %t, %d aliases, gen %d (%d v4, %d v6 prefixes)", s.lists, len(s.aliases), s.generation, s.entriesV4, s.entriesV6)
	}
	return s
}

// apply builds and publishes the tree the settings ask for (files: the lists under dbDir changed); lists off that were off
// are left alone. A build that finds the settings changed under it is dropped and the settings are looked at again; a change
// after that check is the next follow's. A build that could not read every list never replaces one that could (#4391): the next Reload,
// or a follow whose settings differ from the tree's, builds again. Before the first complete one, what could be read is served, and
// each follow builds again too.
func (e *spoaEngine) apply(files bool) *spoaSnapshot {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	cur := e.snap.Load()
	for {
		lists, aliases, filter := e.wantedLists()
		if !lists && !cur.lists || !files && cur.complete && lists == cur.lists && filter == cur.filter {
			return nil
		}
		snap := e.build(lists, aliases, filter)
		if now, _, f := e.wantedLists(); now == lists && f == filter {
			if !snap.complete && cur.lists && cur.complete {
				e.logf("spoa: HAProxy is still answered from the lists read before")
				return nil
			}
			e.gen++
			snap.generation = e.gen
			e.snap.Store(snap)
			return snap
		}
	}
}

// build makes the snapshot of the Deny lists asked for, and of what the firewall has of the Permit aliases named; apply holds reloadMu.
func (e *spoaEngine) build(lists bool, aliases map[string]bool, filter string) *spoaSnapshot {
	complete := true
	unread := func(path string, err error) {
		if err != nil && !os.IsNotExist(err) { // no folder before the first Update, and a list may go while it is looked for
			e.logf("spoa: reading %s: %v", path, err)
			complete = false
		}
	}
	globalBuilder := spoa.NewRadixBuilder[ipMatch]()
	aliasBuilders, keptBuilders := map[string]*spoa.RadixBuilder[ipMatch]{}, map[string]*spoa.RadixBuilder[ipMatch]{}
	permitBuilder, permitCS := spoa.NewRadixBuilder[ipMatch](), false
	lifted := map[string]bool{} // the aliases with a list that an unlock lifts

	if lists && e.dbDir != "" { // without the lists the tree stays empty
		kept := func(string) bool { return true } // whether no unlock lifts the list of this file
		if e.holes != nil {
			if names, err := update.KeptLists(e.holes.store); err != nil {
				e.logf("spoa: no temporary unlock lifts a block in HAProxy, as the sets cannot be read: %v", err)
			} else {
				kept = func(name string) bool { return names[name] }
			}
			var permits map[string]bool
			permits, permitCS = e.permits()
			for alias := range permits {
				nets, err := update.PermitRows(e.holes.store, alias)
				if err != nil {
					e.logf("spoa: the Permit alias %s lifts no block in HAProxy, as its set cannot be read: %v", alias, err)
					continue
				}
				for _, p := range nets {
					permitBuilder.Insert(p, ipMatch{}, false)
				}
			}
		}
		dir := filepath.Join(e.dbDir, "deny")
		entries, err := os.ReadDir(dir) // sorted by name
		unread(dir, err)
		for _, de := range entries {
			if stem, isList := strings.CutSuffix(de.Name(), ".txt"); isList && !kept(de.Name()) {
				lifted[listMatch(stem).Alias] = true
			}
		}
		for _, de := range entries {
			stem, isList := strings.CutSuffix(de.Name(), ".txt")
			if de.IsDir() || !isList {
				continue
			}
			match := listMatch(stem)
			list := stem[strings.IndexByte(stem, '.')+1:] // <feed>_v4 or _v6: its whole name before issue #6119, so filters have it
			if len(aliases) > 0 && !aliases[match.Alias] && !aliases[match.Feed] && !aliases[list] {
				continue
			}
			builders := []*spoa.RadixBuilder[ipMatch]{globalBuilder, builderOf(aliasBuilders, match.Alias)}
			if lifted[match.Alias] && kept(de.Name()) {
				builders = append(builders, builderOf(keptBuilders, match.Alias))
			}
			path := filepath.Join(dir, de.Name())
			unread(path, loadPrefixFile(path, match, builders...))
		}
	}

	globalTree := globalBuilder.Build()
	built := func(builders map[string]*spoa.RadixBuilder[ipMatch]) map[string]*spoa.RadixTree[ipMatch] {
		trees := make(map[string]*spoa.RadixTree[ipMatch], len(builders))
		for alias, b := range builders {
			trees[alias] = b.Build()
		}
		return trees
	}
	byAlias, keptTrees := built(aliasBuilders), built(keptBuilders)
	for alias, tree := range byAlias {
		if !lifted[alias] { // a continent, say: its tree is large, so it is not built twice
			keptTrees[alias] = tree
		}
	}
	v4, v6 := globalTree.Counts()
	return &spoaSnapshot{
		global:    globalTree,
		byAlias:   byAlias,
		kept:      keptTrees,
		permits:   permitBuilder.Build(),
		permitCS:  permitCS,
		loadedAt:  time.Now().UTC(),
		aliases:   slices.Sorted(maps.Keys(aliasBuilders)),
		entriesV4: v4,
		entriesV6: v6,
		lists:     lists,
		complete:  complete,
		filter:    filter,
	}
}

// permits are the Permit aliases whose rule lets in every connection from their addresses, as the platform names them, and whether it has the Permit
// rules before CrowdSec's (#6786). They are read with the lists: a change of them alone waits for the next Update, as it does in the firewall.
func (e *spoaEngine) permits() (aliases map[string]bool, beforeCrowdSec bool) {
	values, _ := e.store.GetClear("spoa") // wantedLists has read them
	csv, _ := values["unlimitedPermits"].(string)
	beforeCrowdSec, _ = values["permitBeforeCrowdsec"].(bool)
	return namesOf(csv), beforeCrowdSec
}

// namesOf are the names of a comma-separated list.
func namesOf(csv string) map[string]bool {
	names := map[string]bool{}
	for name := range strings.SplitSeq(csv, ",") {
		if name != "" {
			names[name] = true
		}
	}
	return names
}

// builderOf is the builder of alias, which it makes at the alias's first list.
func builderOf(builders map[string]*spoa.RadixBuilder[ipMatch], alias string) *spoa.RadixBuilder[ipMatch] {
	if builders[alias] == nil {
		builders[alias] = spoa.NewRadixBuilder[ipMatch]()
	}
	return builders[alias]
}

func loadPrefixFile(path string, match ipMatch, builders ...*spoa.RadixBuilder[ipMatch]) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if idx := strings.IndexAny(line, " \t#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}
		var prefix netip.Prefix
		if addr, err := netip.ParseAddr(line); err == nil {
			if addr.Zone() != "" {
				continue
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		} else if p, err := netip.ParsePrefix(line); err == nil {
			prefix = p.Masked()
		} else {
			continue
		}
		for _, b := range builders {
			b.Insert(prefix, match, false)
		}
	}
	return sc.Err()
}

// Handle evaluates one SPOP NOTIFY frame: the lists' trees, then CrowdSec, told whether the lists banned (it then skips AppSec) and whether a Permit alias
// that goes before it has the address.
func (e *spoaEngine) Handle(ctx context.Context, msgs []spoa.Message) ([]spoa.Action, bool, error) {
	var msg spoa.Message
	var ip netip.Addr
	var aliasOverride string
	for _, m := range msgs {
		if v, ok := m.Arg("src-ip"); ok {
			if addr, ok := v.ParseIP(); ok {
				msg, ip = m, addr
			}
		} else if v, ok := m.Arg("ip"); ok {
			if addr, ok := v.ParseIP(); ok {
				msg, ip = m, addr
			}
		}
		if v, ok := m.Arg("alias"); ok {
			if s, ok := v.AsString(); ok && s != "" {
				aliasOverride = s
			}
		}
		if ip.IsValid() {
			break
		}
	}
	var actions []spoa.Action
	blocked, permitted := false, false
	if snap := e.snap.Load(); snap.lists {
		if _, permitted = snap.permits.Lookup(ip); permitted { // no Deny list blocks it
			actions = []spoa.Action{spoa.SetTxnVar("blocked", spoa.BoolValue(false))}
		} else {
			actions, blocked = e.lookup(snap, ip, aliasOverride)
		}
		permitted = permitted && snap.permitCS
	}
	if e.crowdSec != nil {
		more, csBlocked := e.crowdSec(ctx, ip, msg, blocked, permitted)
		actions, blocked = append(actions, more...), blocked || csBlocked
	}
	// The request's one remediation (#4767): CrowdSec's, while a bouncer answers, else the lists'.
	for _, a := range actions {
		if a.Name == "remediation" {
			return actions, blocked, nil
		}
	}
	remediation := "allow"
	if blocked {
		remediation = "ban"
	}
	return append(actions, spoa.SetTxnVar("remediation", spoa.StringValue(remediation))), blocked, nil
}

// lookup answers from the lists' tree (the alias's alone when the request names one). A temporary unlock lifts the block of every list but the kept ones, as
// it does in the firewall (#6786).
func (e *spoaEngine) lookup(snap *spoaSnapshot, ip netip.Addr, aliasOverride string) ([]spoa.Action, bool) {
	if !ip.IsValid() {
		return []spoa.Action{spoa.SetTxnVar("blocked", spoa.BoolValue(false))}, false
	}

	tree := snap.global
	if aliasOverride != "" {
		tree = snap.byAlias[aliasOverride]
	}
	m, ok := tree.Lookup(ip)
	if ok && e.holes != nil && e.holes.unlocked(ip) {
		m, ok = snap.keptMatch(ip, aliasOverride)
	}
	if ok {
		e.recordHit(m.Alias, m.Feed)
		return []spoa.Action{
			spoa.SetTxnVar("blocked", spoa.BoolValue(true)),
			spoa.SetTxnVar("alias", spoa.StringValue(m.Alias)),
			spoa.SetTxnVar("feed", spoa.StringValue(m.Feed)),
			spoa.SetTxnVar("action", spoa.StringValue(m.Action)),
		}, true
	}
	return []spoa.Action{spoa.SetTxnVar("blocked", spoa.BoolValue(false))}, false
}

// keptMatch is the match of ip in the lists that no unlock lifts, of alias or, for "", of the first alias that has one.
func (s *spoaSnapshot) keptMatch(ip netip.Addr, alias string) (ipMatch, bool) {
	if alias != "" {
		return s.kept[alias].Lookup(ip)
	}
	for _, alias := range s.aliases {
		if m, ok := s.kept[alias].Lookup(ip); ok {
			return m, true
		}
	}
	return ipMatch{}, false
}

func (e *spoaEngine) recordHit(alias, feed string) {
	e.hitsMu.Lock()
	e.byAlias[alias]++
	e.byFeed[feed]++
	e.hitsMu.Unlock()
}

type spoaStatusResp struct {
	Enabled    bool              `json:"enabled"`
	Listen     string            `json:"listen"`
	ListenErr  string            `json:"listenError,omitempty"` // spoaEngine.fault
	Generation uint64            `json:"generation"`
	LoadedAt   int64             `json:"loadedAt"`
	EntriesV4  int               `json:"entriesV4"`
	EntriesV6  int               `json:"entriesV6"`
	Aliases    []string          `json:"aliases"`
	Lookups    uint64            `json:"lookups"`
	Blocked    uint64            `json:"blocked"`
	Errors     uint64            `json:"errors"`
	ByAlias    map[string]uint64 `json:"byAlias"`
	ByFeed     map[string]uint64 `json:"byFeed"`
}

// status is the listener's: Enabled says whether it answers from the lists, its counters cover CrowdSec's answers too.
func (e *spoaEngine) status() spoaStatusResp {
	if e == nil {
		return spoaStatusResp{Enabled: false, Aliases: []string{}, ByAlias: map[string]uint64{}, ByFeed: map[string]uint64{}}
	}
	snap := e.snap.Load()
	e.srvMu.Lock()
	listen, srv, fault := e.listen, e.srv, e.fault
	e.srvMu.Unlock()
	var loadedAt int64
	if !snap.loadedAt.IsZero() {
		loadedAt = snap.loadedAt.Unix()
	}
	resp := spoaStatusResp{
		Enabled:    snap.lists,
		Listen:     listen,
		ListenErr:  fault,
		Generation: snap.generation,
		LoadedAt:   loadedAt,
		EntriesV4:  snap.entriesV4,
		EntriesV6:  snap.entriesV6,
		Aliases:    slices.Clone(snap.aliases),
		ByAlias:    map[string]uint64{},
		ByFeed:     map[string]uint64{},
	}
	if resp.Aliases == nil {
		resp.Aliases = []string{}
	}
	if srv != nil {
		m := srv.Metrics()
		resp.Lookups = m.Lookups
		resp.Blocked = m.Blocked
		resp.Errors = m.Errors
	}
	e.hitsMu.Lock()
	for k, v := range e.byAlias {
		resp.ByAlias[k] = v
	}
	for k, v := range e.byFeed {
		resp.ByFeed[k] = v
	}
	e.hitsMu.Unlock()
	return resp
}

// use serves SPOA on f, the Outpost's socket for addr (#4303), in place of the listener served until now. The address already
// served keeps its listener: f is closed, or nil as the Outpost was refused addr because Core itself still holds it (#4804). f nil
// for another address: no listener, refused saying why the Outpost could not bind addr or hand it over. It reports whether Core listens as asked.
func (e *spoaEngine) use(addr string, f *os.File, refused string) bool {
	if e == nil { // DNS-only mode, for which the Outpost holds no SPOA socket
		return true
	}
	e.srvMu.Lock()
	defer e.srvMu.Unlock()
	if e.srv != nil && addr == e.listen {
		if f != nil {
			_ = f.Close()
		}
		return true
	}
	e.stop()
	var ln net.Listener
	if f != nil {
		var err error
		ln, err = net.FileListener(f)
		_ = f.Close()
		if err != nil {
			refused = err.Error()
		}
	}
	if ln == nil {
		if refused != "" && refused != e.refusal {
			// HAProxy loses its checks, never Core: DNS and the API keep serving
			e.logf("cannot listen for SPOA on %s: %s", addr, refused)
		}
		e.refusal = refused
		return refused == ""
	}
	e.refusal = ""
	e.serve(addr, ln)
	return true
}

// listenOwn has Core's own SPOA socket follow the settings (#5093): it is there while they have SPOA on, for the lists or for
// CrowdSec, as the Outpost's is on pfSense. One that cannot be made is tried again at the next settings change.
func (e *spoaEngine) listenOwn() {
	e.srvMu.Lock()
	defer e.srvMu.Unlock()
	if e.own == nil {
		return
	}
	fault := ""
	switch {
	case !e.on():
		e.stop()
	case e.srv != nil:
		return
	case e.own.path == "":
		fault = "Core was given no --spoa-socket"
	default:
		ln, err := unixsock.Listen(e.own.path, e.own.gid)
		if err != nil {
			fault = err.Error()
			break
		}
		e.serve(e.own.path, ln)
	}
	if fault != "" && fault != e.fault {
		e.logf("cannot listen for SPOA: %s", fault)
	}
	e.fault = fault
}

// on reports whether the settings ask for a SPOA listener: for pfBlockerNG's lists, or for CrowdSec while it is enabled.
func (e *spoaEngine) on() bool {
	lists, _ := e.store.GetClear("spoa") // settings not initialized yet: nil, and SPOA is off
	crowdSec, _ := e.store.GetClear("crowdsec")
	return lists["enabled"] == true || crowdSec["enabled"] == true && crowdSec["spoa"] == true
}

// serve serves SPOA on ln, the listener of addr; e.srvMu is held and no other listener is served.
func (e *spoaEngine) serve(addr string, ln net.Listener) {
	srv, err := spoa.NewServer(spoa.ServerConfig{Logf: e.logf, Handler: e.Handle, MaxFrameSize: spoaMaxFrame}, ln)
	if err != nil {
		_ = ln.Close()
		e.logf("cannot serve SPOA on %s: %v", addr, err)
		return
	}
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan struct{})
	go func() {
		err := srv.Serve(ctx)
		close(done) // before the lock: stop waits for it and holds srvMu
		if err == nil {
			return
		}
		e.logf("spoa stopped: %v", err)
		e.srvMu.Lock()
		defer e.srvMu.Unlock()
		if e.srv == srv { // Core listens no more, and says so; the next settings change has it listen again (#4391)
			e.stop()
			if e.own != nil {
				e.fault = "stopped: " + err.Error()
			}
		}
	}()
	e.listen, e.srv, e.stopSrv = addr, srv, func() { cancel(); <-done }
	snap := e.snap.Load()
	e.logf("serving SPOA on %s (lists %t: %d v4, %d v6 prefixes across %d aliases)", addr, snap.lists, snap.entriesV4, snap.entriesV6, len(snap.aliases))
}

// close stops the SPOA listener: Core exits.
func (e *spoaEngine) close() {
	e.srvMu.Lock()
	defer e.srvMu.Unlock()
	e.own = nil // a follow still running makes no socket again
	e.stop()
}

// stop stops the listener served, if any, and waits for it; e.srvMu is held.
func (e *spoaEngine) stop() {
	if e.stopSrv != nil {
		e.stopSrv()
	}
	e.listen, e.srv, e.stopSrv = "", nil, nil
}

func spoaMethods(e *spoaEngine) map[string]method {
	return map[string]method{
		"GetSPOAStatus": {call: func(_ context.Context, params []byte) (any, error) {
			if err := decodeParams(params, &struct{}{}); err != nil {
				return nil, err
			}
			return e.status(), nil
		}},
		"ReloadSPOA": {mutating: true, call: func(_ context.Context, params []byte) (any, error) {
			var p struct {
				RequestID string `json:"requestId"`
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			if e == nil {
				return e.status(), nil
			}
			e.Reload()
			return e.status(), nil
		}},
	}
}

// wrap has SettingsChanged answer once settings/spoa is applied (#4454): a change of the lists' switch or alias filter
// rebuilds the tree before it answers, any other change leaves it as it is. Core's own listener (#5093) follows before it answers too.
func (e *spoaEngine) wrap(methods map[string]method) {
	m := methods["SettingsChanged"]
	call := m.call
	m.call = func(ctx context.Context, params []byte) (any, error) {
		res, err := call(ctx, params)
		if err == nil {
			e.follow()
		}
		return res, err
	}
	methods["SettingsChanged"] = m
}
