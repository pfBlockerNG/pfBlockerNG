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
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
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
	generation uint64
	loadedAt   time.Time
	aliases    []string
	entriesV4  int
	entriesV6  int
	lists      bool   // the settings had the lists on: the tree is theirs
	filter     string // the settings' alias filter the tree was built with, as wantedLists keys it
}

// spoaEngine is Core's one HAProxy SPOA listener's handler (#4303): it answers from pfBlockerNG's IP lists (hot-swapped on
// updates and settings changes) while settings/spoa has them on (#4454), and from CrowdSec while crowdSec is set and answers.
type spoaEngine struct {
	ctx      context.Context // what the listener serves under: Core's run
	dbDir    string
	store    *settings.Store                                                                                 // nil: the lists stay off
	crowdSec func(ctx context.Context, ip netip.Addr, msg spoa.Message, listsBan bool) ([]spoa.Action, bool) // nil: no CrowdSec
	logf     func(string, ...any)

	reloadMu sync.Mutex
	gen      uint64
	catalog  map[string]feedMeta // the feed catalog the lists under dbDir were last read with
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
		store.Watch(func() { go e.follow() })
	}
	return e
}

type feedMeta struct {
	alias  string
	feed   string
	action string
}

// feedCatalog builds a lookup from "<class>/<stem>" -> (alias, feed, action) using Core's settings snapshot.
func (e *spoaEngine) feedCatalog() map[string]feedMeta {
	out := map[string]feedMeta{}
	if e.store == nil {
		return out
	}
	snap, err := e.store.Get([]string{"feeds/ipv4", "feeds/ipv6", "feeds/geoip"})
	if err != nil || !snap.Initialized {
		return out
	}
	byID := map[string]map[string]any{}
	for _, p := range snap.Projections {
		byID[strings.TrimPrefix(p.ResourceID, "settings/")] = p.Value
	}
	for _, fam := range []struct {
		proj, suffix string
	}{{"feeds/ipv4", "_v4"}, {"feeds/ipv6", "_v6"}} {
		sec := byID[fam.proj]
		groups, _ := sec["groups"].([]any)
		for _, raw := range groups {
			g, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			action, _ := g["action"].(string)
			class := actionClass(action)
			if class == "" {
				continue
			}
			name, _ := g["name"].(string)
			if name == "" {
				continue
			}
			alias := "pfB_" + name + fam.suffix
			out[class+"/"+alias+"_custom"] = feedMeta{alias: alias, feed: name + "_custom", action: class}
			feeds, _ := g["feeds"].([]any)
			for _, fraw := range feeds {
				f, ok := fraw.(map[string]any)
				if !ok {
					continue
				}
				state, _ := f["state"].(string)
				if state == "disabled" {
					continue
				}
				header, _ := f["header"].(string)
				if header == "" {
					continue
				}
				out[class+"/"+header+fam.suffix] = feedMeta{alias: alias, feed: header, action: class}
				out[class+"/"+header] = feedMeta{alias: alias, feed: header, action: class}
			}
		}
	}
	return out
}

// wantedLists is what settings/spoa asks for: whether the lists are answered from, and the alias filter (empty: every deny
// alias); filter is the set's key, sorted.
func (e *spoaEngine) wantedLists() (lists bool, aliases map[string]bool, filter string) {
	aliases = map[string]bool{}
	if e.store == nil {
		return false, aliases, ""
	}
	values, err := e.store.GetClear("spoa")
	if err != nil {
		return false, aliases, ""
	}
	lists, _ = values["enabled"].(bool)
	csv, _ := values["aliases"].(string)
	for name := range strings.SplitSeq(csv, ",") {
		if name != "" {
			aliases[name] = true
		}
	}
	return lists, aliases, strings.Join(slices.Sorted(maps.Keys(aliases)), ",")
}

func actionClass(action string) string {
	switch {
	case strings.HasPrefix(action, "Deny_"), action == "Alias_Deny":
		return "deny"
	case strings.HasPrefix(action, "Permit_"), action == "Alias_Permit":
		return "permit"
	case strings.HasPrefix(action, "Match_"), action == "Alias_Match":
		return "match"
	case action == "Alias_Native":
		return "native"
	default:
		return ""
	}
}

// Reload reads the lists under dbDir again, as at startup, after an Update or on ReloadSPOA, with the feed catalog the
// settings hold now, and publishes their tree; nil: the lists are off and were off until now, and nothing was rebuilt.
func (e *spoaEngine) Reload() *spoaSnapshot { return e.apply(true) }

// follow publishes the tree the settings ask for once they changed the lists' switch or alias filter (#4454), with the feed
// catalog the lists were last read with: a feeds change waits for the Update that applies it; nil: nothing was rebuilt. Core's own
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
// after that check is the next follow's.
func (e *spoaEngine) apply(files bool) *spoaSnapshot {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	if files || e.catalog == nil {
		e.catalog = e.feedCatalog()
	}
	for {
		lists, aliases, filter := e.wantedLists()
		if cur := e.snap.Load(); !lists && !cur.lists || !files && lists == cur.lists && filter == cur.filter {
			return nil
		}
		snap := e.build(lists, aliases, filter)
		if now, _, f := e.wantedLists(); now == lists && f == filter {
			e.gen++
			snap.generation = e.gen
			e.snap.Store(snap)
			return snap
		}
	}
}

// build makes the snapshot of the lists asked for; apply holds reloadMu.
func (e *spoaEngine) build(lists bool, aliases map[string]bool, filter string) *spoaSnapshot {
	catalog := e.catalog
	globalBuilder := spoa.NewRadixBuilder[ipMatch]()
	aliasBuilders := map[string]*spoa.RadixBuilder[ipMatch]{}

	classes := []string{"deny"}
	if len(aliases) > 0 {
		classes = []string{"deny", "permit", "match", "native"}
	}

	if lists && e.dbDir != "" { // without the lists the tree stays empty
		for _, class := range classes {
			dir := filepath.Join(e.dbDir, class)
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			names := make([]string, 0, len(entries))
			for _, de := range entries {
				if !de.IsDir() && strings.HasSuffix(de.Name(), ".txt") {
					names = append(names, de.Name())
				}
			}
			slices.Sort(names)
			for _, name := range names {
				stem := strings.TrimSuffix(name, ".txt")
				meta, ok := catalog[class+"/"+stem]
				if !ok {
					alias := stem
					if !strings.HasPrefix(alias, "pfB_") && !strings.HasPrefix(alias, "DNSBLIP") {
						alias = "pfB_" + alias
					}
					meta = feedMeta{alias: alias, feed: stem, action: class}
				}
				if len(aliases) > 0 && !aliases[meta.alias] && !aliases[meta.feed] && !aliases[stem] {
					continue
				}
				ab := aliasBuilders[meta.alias]
				if ab == nil {
					ab = spoa.NewRadixBuilder[ipMatch]()
					aliasBuilders[meta.alias] = ab
				}
				match := ipMatch{Alias: meta.alias, Feed: meta.feed, Action: meta.action}
				if err := loadPrefixFile(filepath.Join(dir, name), match, globalBuilder, ab); err != nil && !os.IsNotExist(err) {
					e.logf("spoa: reading %s: %v", filepath.Join(dir, name), err)
				}
			}
		}
	}

	globalTree := globalBuilder.Build()
	byAlias := make(map[string]*spoa.RadixTree[ipMatch], len(aliasBuilders))
	aliasNames := make([]string, 0, len(aliasBuilders))
	for alias, ab := range aliasBuilders {
		byAlias[alias] = ab.Build()
		aliasNames = append(aliasNames, alias)
	}
	slices.Sort(aliasNames)
	v4, v6 := globalTree.Counts()
	return &spoaSnapshot{
		global:    globalTree,
		byAlias:   byAlias,
		loadedAt:  time.Now().UTC(),
		aliases:   aliasNames,
		entriesV4: v4,
		entriesV6: v6,
		lists:     lists,
		filter:    filter,
	}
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

// Handle evaluates one SPOP NOTIFY frame: the lists' tree, then CrowdSec, told whether the lists banned (it then skips AppSec).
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
	blocked := false
	if snap := e.snap.Load(); snap.lists {
		actions, blocked = e.lookup(snap, ip, aliasOverride)
	}
	if e.crowdSec != nil {
		more, csBlocked := e.crowdSec(ctx, ip, msg, blocked)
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

// lookup answers from the lists' tree (the alias's alone when the request names one).
func (e *spoaEngine) lookup(snap *spoaSnapshot, ip netip.Addr, aliasOverride string) ([]spoa.Action, bool) {
	if !ip.IsValid() {
		return []spoa.Action{spoa.SetTxnVar("blocked", spoa.BoolValue(false))}, false
	}

	tree := snap.global
	if aliasOverride != "" {
		tree = snap.byAlias[aliasOverride]
	}
	if m, ok := tree.Lookup(ip); ok {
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
// for another address: no listener, refused saying why the Outpost could not bind addr.
func (e *spoaEngine) use(addr string, f *os.File, refused string) {
	if e == nil { // DNS-only mode, for which the Outpost holds no SPOA socket
		return
	}
	e.srvMu.Lock()
	defer e.srvMu.Unlock()
	if e.srv != nil && addr == e.listen {
		if f != nil {
			_ = f.Close()
		}
		return
	}
	e.stop()
	if f == nil {
		if refused != "" && refused != e.refusal {
			// HAProxy loses its checks, never Core: DNS and the API keep serving
			e.logf("cannot listen for SPOA on %s: %s", addr, refused)
		}
		e.refusal = refused
		return
	}
	e.refusal = ""
	ln, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		e.logf("cannot serve SPOA on %s: %v", addr, err)
		return
	}
	e.serve(addr, ln)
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
		defer close(done)
		if err := srv.Serve(ctx); err != nil {
			e.logf("spoa stopped: %v", err)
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
