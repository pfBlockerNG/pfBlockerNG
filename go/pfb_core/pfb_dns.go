package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/pinhole"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// snapshotFile is the DNSBL snapshot the Update worker writes into Core's state directory (update.DNSBLSet.Snapshot).
const snapshotFile = "dnsbl.snapshot"

// dnsPlatform is the DNS platform driver (outpostDNS on pfSense, fileDNS elsewhere): the platform document pfB-DNS is configured
// from (go/internal/platform, #4448), and the notices of pfB-DNS and pfB-ZTA. The Outpost stops and starts Unbound for Standalone (#4303).
type dnsPlatform interface {
	Platform(ctx context.Context) (json.RawMessage, error)
	Notice(ctx context.Context, which, text string) error // which: settings.NoticeDNS, NoticeZTA or NoticeDNSBL
	// Neighbours is which MAC address holds each client address now, and on which interface (#1621)
	Neighbours(ctx context.Context) (map[netip.Addr]link.Neighbour, error)
	// Pinholes carries out op on the firewall's pinholes (#5744)
	Pinholes(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error)
}

// dnsPlatformWait bounds a read of the platform document, the driver's first pass over the platform included; a read that fails
// is tried again dnsPlatformRetry later.
const dnsPlatformWait = 15 * time.Second

var dnsPlatformRetry = 30 * time.Second

// pfbDNS is pfB-DNS in Core's process (#4303 slice B-c): what it serves comes from Core's settings and the platform's data
// (dnsConfigOf), each change reaching the gateway in place; the decider's data comes from the snapshot file.
type pfbDNS struct {
	gateway  *dns.Gateway
	stateDir string // Core's state folder
	snapshot string
	settings *settings.Store
	store    *resources.Store // nil without --resource-dir: no temporary unlocks
	platform dnsPlatform
	own      *ownListeners                       // the binder when Core binds its sockets itself (#4740); nil with the Outpost
	events   *eventlog.Log                       // gets the rows of pfB-DNS's logs, and the names the platform document holds; nil: there is none
	rows     func(line string, columns []string) // takes the rows of pfB-DNS's logs instead of these and events (#4980); nil: nothing does
	names    platform.Firewall                   // those it held last; the worker's alone
	log      *log.Logger                         // the gateway's lines, without Core's prefix: pfBlockerNG reads them as pfb-dns wrote them
	zone     func() *time.Location               // the platform's time zone, read at every call; nil: the process's own
	ctx      context.Context                     // Core's run, until stop
	cancel   context.CancelFunc
	done     chan struct{}  // closed once the worker (serve) has returned
	notices  sync.WaitGroup // the notices filed, which stop waits for

	kick chan struct{} // the worker (serve) has something to do
	mu   sync.Mutex
	want wants // what the worker is to do
	// an Update ended, and the snapshot it left has not gone to a serving decider, nor need one (#4850): set by reload, ended by the worker
	loading bool
	// the unlocks and snapshot the serving decider was given: set only once a boot serves (booted), and by each change told to it since
	served struct {
		unlocks  []dnsbl.Unlock
		snapshot os.FileInfo
	}
	booting  struct{ snapshot os.FileInfo } // what the boot in progress read
	doc      *platform.DNS                  // the platform document, each failed section keeping its last good data; nil before the first read
	plain    []string                       // the plain DNS addresses served, for the router's own name
	warned   string                         // the warnings logged last
	unread   string                         // the sections pfB-DNS waits for, as logged last
	failed   string                         // the failed sections, as logged last
	noDoc    string                         // why the platform document cannot be read, as logged last; "" after a read that worked
	retry    *time.Timer                    // asks for the platform document again after a failed read; the worker's alone
	expiry   *time.Timer                    // serves the leases again at the next expiry, at most a minute away; the worker's alone
	endWait  context.CancelFunc             // stops the wait for the first expiry of the unlocks read last (rereadAtFirstExpiry)
	asked    uint64                         // counts SettingsChanged: the reconfigure generation each answers (#4303)
	pinholes *pinhole.Keeper                // pfB-ZTA's, in the firewall (#5744)
	endHoles context.CancelFunc             // stops pinholes, once no reply can need one
	protects *pinhole.Protection            // what the settings and the platform have pinholes protect, without what depends on the client; nil before the first configuration; the worker's alone
	exempts  *time.Timer                    // looks again who is exempt, when that may have changed; the worker's alone
	mode     string                         // pfB-ZTA's for a client whose policies set none; the worker's alone
	bypass   decider.Bypass                 // whom pfB-DNS bypassed when it last served; the worker's alone
	noDNSBL  bool                           // the configuration to serve has no DNSBL, so nobody is bypassed; the worker's alone
	settled  bool                           // bypass is known in this run, or pfB-DNS could not start; the worker's alone
	told     *string                        // the text of NoticeDNSBL filed last, nil before this run's first; the worker's alone
	instance string                         // this Core's run, as GetDNSStatus names it: a restart is another (#4459)

	clientState
}

// dnsSettings is the dns and policy/dnsbl projections pfB-DNS serves (projection).
func (h *pfbDNS) dnsSettings() (dnsValues, policy map[string]any) {
	return h.projection("dns"), h.projection("policy/dnsbl")
}

// projection is the projection id as Core holds it, its defaults while the settings are not initialized, but for the settings that wait
// for an Update: those are as the last one applied them (#6100).
func (h *pfbDNS) projection(id string) map[string]any {
	values, err := h.settings.GetClear(id)
	if err != nil {
		values = h.defaults(id)
	}
	waits := update.DNSApplied(h.stateDir)[id]
	if list, _ := values["groupPolicyBypassList"].([]any); len(list) == 0 { // Core empties it once a Group Policy does its work (MigrateBypass)
		delete(waits, "groupPolicyBypassList")
	}
	maps.Copy(values, waits)
	return values
}

func (h *pfbDNS) defaults(id string) map[string]any {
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

// unlocks is the domain and kind of the unexpired temporary unlocks and locks Core holds (issue #1508): a boot or a reload
// after an expiry never serves the ended one, though its timer has not yet republished the manifest without it.
func (h *pfbDNS) unlocks() []dnsbl.Unlock {
	if h.store == nil {
		return nil
	}
	held, err := dnsbl.Unlocks(h.store)
	if err != nil {
		h.log.Printf("the temporary unlocks cannot be read, none is served: %v", err)
	}
	held = dnsbl.LiveUnlocks(held, clockNow())
	h.rereadAtFirstExpiry(held)
	served := make([]dnsbl.Unlock, len(held))
	for i, u := range held {
		served[i] = dnsbl.Unlock{Domain: u.Domain, Lock: u.Lock} // a new expiry alone composes no new generation
	}
	return served
}

// rereadAtFirstExpiry has the worker read the unlocks again at the first expiry among held, so pfB-DNS stops serving an unlock
// at its expiry even while an Update holds the store and its timer cannot republish the manifest yet (issue #1508).
func (h *pfbDNS) rereadAtFirstExpiry(held []dnsbl.Unlock) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.endWait != nil {
		h.endWait()
		h.endWait = nil
	}
	if len(held) == 0 {
		return
	}
	first := slices.MinFunc(held, func(a, b dnsbl.Unlock) int { return cmp.Compare(a.Expires, b.Expires) })
	ctx, cancel := context.WithCancel(h.ctx)
	h.endWait = cancel
	end := clockAfter(time.Unix(first.Expires, 0).Sub(clockNow()))
	go func() {
		select {
		case <-ctx.Done():
		case <-end:
			h.tell(func(w *wants) { w.unlocks = true })
		}
	}()
}

// source is what a boot loads its decider from: the snapshot file, and the settings and unlocks Core holds now. Nothing is
// recorded as served until the boot serves (booted).
func (h *pfbDNS) source() decider.Options {
	dnsValues, policy := h.dnsSettings()
	snapshot, _ := os.Stat(h.snapshot)
	h.mu.Lock()
	h.booting.snapshot = snapshot
	h.mu.Unlock()
	h.setMemoryLimit()
	opts := decider.Options{Snapshot: h.snapshot, DNS: dnsValues, Policy: policy, Unlocks: h.unlocks(), Logf: h.log.Printf, PoliciesOf: h.policiesOf,
		Published: func() { h.tell(func(w *wants) { w.exempt = true }) }}
	if h.rows != nil {
		opts.Rows, opts.RowsOnly = h.rows, true
	} else if h.events != nil {
		opts.Rows = h.events.DNSRow
	}
	return opts
}

// booted records what the decider that now serves was booted from, then has the worker serve whatever changed meanwhile.
func (h *pfbDNS) booted(opts decider.Options) {
	h.mu.Lock()
	h.served.unlocks, h.served.snapshot = opts.Unlocks, h.booting.snapshot
	h.mu.Unlock()
	h.tell(func(w *wants) { w.settings, w.unlocks, w.reload = true, true, true })
}

type wants = struct{ config, leases, settings, unlocks, reload, exempt bool }

// tell has the worker do what set asks; it never waits.
func (h *pfbDNS) tell(set func(*wants)) {
	h.mu.Lock()
	set(&h.want)
	h.mu.Unlock()
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// serve is the worker: one change at a time, each coalesced with those that came meanwhile, until Core's run ends or stop. The
// platform document is read at the start and whenever the driver says it changed (PlatformChanged): the driver refreshes it.
// The settings go to the decider before the gateway is asked for their generation, so that a generation reported applied has both
// served (#4842); the snapshot goes last, as its load must not delay a listener change.
func (h *pfbDNS) serve() {
	defer close(h.done)
	var taken uint64 // the latest reconfigure generation whose settings the decider took: one it refused is never reported applied
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-h.kick:
		}
		if h.ctx.Err() != nil { // a kick that came with the stop: no work after it
			return
		}
		h.mu.Lock()
		want, asked := h.want, h.asked
		h.want = wants{}
		h.mu.Unlock()
		if (want.settings || want.reload) && h.serveSettings() {
			taken = asked
		}
		var clients *compiledClients
		if want.config {
			clients = h.configure(taken)
		} else if want.leases {
			h.serveLeases()
		}
		served := (want.unlocks || want.reload) && h.serveData(want.reload) && want.reload
		h.mu.Lock()
		if !h.want.reload && (served || h.gateway.Off()) { // off, the next boot reads the file
			h.loading = false
		}
		h.mu.Unlock()
		if want.reload {
			clients = cmp.Or(h.compileClients(), clients) // the snapshot brought the Group Policies
		}
		if want.exempt || want.reload {
			h.protect()
		}
		if want.config || want.reload {
			h.tellSnapshot()
		}
		if clients != nil { // told once, as the snapshot may have switched off a policy that configure still found served (#5197)
			h.reportClients(clients)
		}
	}
}

// tellSnapshot files the notice that the DNSBL served is not what the last Update built (#4986), or closes it, also one that an earlier run of
// Core filed.
func (h *pfbDNS) tellSnapshot() {
	st, err := h.gateway.Status()
	if err != nil || h.protects == nil || st.DNSBL == nil && !h.noDNSBL && !h.gateway.Off() { // not configured yet, starting, or failed
		return
	}
	text := ""
	if st.DNSBL != nil && st.DNSBL.Problem != "" && !h.gateway.Off() { // turned off, the old decider may still be there
		text = "DNSBL: " + st.DNSBL.Problem + ". Run an Update to build the DNSBL again."
	}
	if h.told == nil || *h.told != text {
		h.told = &text
		h.notice(settings.NoticeDNSBL, text)
	}
}

// configure reads the settings and the platform document, and has the gateway serve what they make (latest wins). A document the
// driver cannot give keeps the last and is asked for again, and a failed section keeps its last good data (merged). pfB-DNS serves nothing until every section
// but the leases has had good data (#4448): Unbound keeps its port meanwhile. Standalone first makes sure Unbound runs, so that it
// answers until pfB-DNS takes over (after a crash, Unbound is down). The gateway reports generation applied once it serves what
// they make. The Group Policies it returns, nil for none, are compiled before the gateway changes its listeners: one that lost them serves
// no policies to compile.
func (h *pfbDNS) configure(generation uint64) *compiledClients {
	ctx, cancel := context.WithTimeout(h.ctx, dnsPlatformWait)
	doc, err := h.readPlatform(ctx)
	cancel()
	if err != nil {
		if why := err.Error(); why != h.noDoc { // it may stay so, as on a box without a DNS service (#6559)
			h.noDoc = why
			h.log.Printf("pfB-DNS: the platform document cannot be read, it is read again every %v: %v", dnsPlatformRetry, err)
		}
		if h.retry == nil {
			h.retry = time.AfterFunc(dnsPlatformRetry, func() { h.tell(func(w *wants) { w.config = true }) })
		} else {
			h.retry.Reset(dnsPlatformRetry)
		}
	} else {
		h.noDoc = ""
		h.doc = h.merged(doc.DNS)
		if doc.Firewall.Good() {
			h.names = doc.Firewall
		}
		h.takeClients(doc)
	}
	clients := h.compileClients()
	if h.events != nil {
		h.events.SetNames(h.names) // without a document too: its rows wait for the first names
	}
	if h.doc == nil {
		return clients
	}
	if why := unreadSections(append(h.doc.Sections(), h.held.Load().sections()...)); why != h.unread {
		h.unread = why
		if why != "" {
			h.log.Printf("pfB-DNS serves nothing until the platform's %s can be read", why)
		}
	}
	if h.unread != "" {
		return clients
	}
	facts := &dnsFacts{h.doc.Facts()}
	in := h.inputs()
	cfg, warnings := dnsConfigOf(in, facts)
	h.protects = &pinhole.Protection{} // none without a configuration to serve: no reply would ever open an address
	if cfg != nil {
		h.noDNSBL = cfg.NoModule
		var missing []string
		h.mode = pfbSettings(in.pfbdns).text("ztaMode")
		aliases := h.held.Load().aliases.Aliases
		exempt := pfbSettings(in.pfbdns).text("ztaExempt")
		if _, found := aliases[exempt]; !found && exempt != "" { // a renamed alias has its new name in the saved settings only
			if saved, err := h.settings.GetClear("pfbdns"); err == nil {
				in.pfbdns["ztaExempt"] = saved["ztaExempt"]
			}
		}
		*h.protects, missing = facts.protection(in.pfbdns, aliases)
		warnings = append(warnings, missing...)
	}
	h.protect()
	if text := strings.Join(warnings, "\n"); text != h.warned {
		for _, w := range warnings {
			h.log.Printf("DNS proxy: %s", w)
		}
		h.warned = text
	}
	if cfg != nil {
		h.plain = slices.DeleteFunc(slices.Clone(cfg.Listen), func(a string) bool { return slices.Contains(dnsLoopback, a) })
		h.plain = append(h.plain, cfg.Listen53...)
	}
	// the ACL and the local records go first (#4416, #4448): a gateway this starts answers by them from its first query
	h.gateway.SetACL(h.doc.ACLs)
	h.serveLeases()
	if h.own != nil { // told before the gateway asks it for the sockets
		plan, _ := dnslisten.PlanOf(in.listen(), &facts.Facts)
		h.own.plan.Store(plan)
	}
	h.gateway.ApplyGeneration(cfg, generation)
	return clients
}

// protect has the pinholes protect h.protects, with the mode that each client has now (#5744): that of its first Group Policy that sets one, else
// h.mode. The clients that are off are exempt, which a Group Policy with Bypass All counts as, and so are those of a temporary bypass or the
// bypass list: they are not held to pfB-DNS's answers either. While pfB-DNS does not serve, what it decided by last stays in force, with the bypass
// list as it is by then.
// Until it first serves in this run, or cannot start, the firewall keeps what the run before told it.
func (h *pfbDNS) protect() {
	if h.exempts != nil {
		h.exempts.Stop()
	}
	if h.protects == nil {
		return
	}
	p := *h.protects
	if len(p.Interfaces) > 0 {
		now := clockNow()
		minute := now.Truncate(time.Minute).Add(time.Minute).Sub(now)
		var again time.Duration // until the next look; 0: at a change only
		var compiled *clientpolicy.Generation
		if b, serves := h.gateway.Bypass(); serves {
			h.bypass, h.settled = b, true
			compiled = h.compiled(b.Clients)
		} else if h.settled = h.settled || h.gateway.Failed(); !h.settled {
			again = time.Second // booted tells of a start, and nothing of a failed one
		} else { // nothing tells of a bypass that begins or ends
			h.bypass.List, again = b.List, minute
		}
		if h.noDNSBL {
			h.bypass = decider.Bypass{}
		}
		if p.Unsettled = !h.settled; h.settled {
			if compiled == nil {
				compiled = h.compile(h.bypass.Clients, true).policies // compileClients leaves them as they are until pfB-DNS serves
			}
			if h.perClient(&p, compiled, now) {
				again = minute
			}
		}
		if again > 0 {
			h.exempts = time.AfterFunc(again, func() { h.tell(func(w *wants) { w.exempt = true }) })
		}
	}
	h.pinholes.Protect(p)
}

// perClient sets what of p depends on the client, by the policies of g at now, and reports whether nothing tells of the next change of it. p protects
// nothing when no policy can set a mode but off, and h.mode is off.
func (h *pfbDNS) perClient(p *pinhole.Protection, g *clientpolicy.Generation, now time.Time) (again bool) {
	const off = "off"
	modes, on := map[string]string{clientpolicy.Baseline: h.mode}, h.mode != off
	var all []clientpolicy.ZTA // of the policies that say something
	for _, z := range g.ZTA() {
		if slices.Contains(h.bypass.Policies, z.Policy) {
			z.Mode = off
		} else if z.Mode == "" && len(z.ExemptTo) == 0 {
			continue
		}
		all, modes[z.Policy] = append(all, z), z.Mode
		on, again = on || z.Mode != "" && z.Mode != off, again || z.Timed // a Schedule changes with the minute, and a clock that is set is seen within one
	}
	if !on {
		*p = pinhole.Protection{}
		return false
	}
	if len(all) == 0 { // h.mode is everyone's
		p.ExemptFrom = networks(h.bypass.List)
		switch h.mode {
		case "monitor":
			p.Monitor = link.Everyone()
		case "enforce":
			p.Enforce = link.Everyone()
		}
		return false
	}
	if g.NeedsMAC() { // an exempt device may never ask, and one that took its address is never denied
		h.neighbours.fresh(h.ctx)
		again = true
	}
	known := h.neighbours.macs()
	covered := func(is func(policies []string) bool) []netip.Prefix { return networks(g.Covered(is, known, now)) }
	of := func(mode string) []netip.Prefix {
		return covered(func(policies []string) bool {
			i := slices.IndexFunc(policies, func(id string) bool { return modes[id] != "" }) // Baseline has one
			return modes[policies[i]] == mode
		})
	}
	p.ExemptFrom = networks(slices.Concat(h.bypass.List, of(off)))
	p.Monitor, p.Enforce = of("monitor"), of("enforce")
	for _, z := range all {
		to := networks(z.ExemptTo)
		if len(to) == 0 {
			continue
		}
		from := covered(func(policies []string) bool { // after Bypass all no policy applies
			i := slices.IndexFunc(policies, func(id string) bool { return id == z.Policy || slices.Contains(h.bypass.Policies, id) })
			return i >= 0 && policies[i] == z.Policy
		})
		if len(from) > 0 {
			p.Exempt = append(p.Exempt, link.PinholeExemption{From: from, To: to})
		}
	}
	return again
}

// serveLeases has the gateway serve the local records with the document's leases that have not expired, a failed family's kept
// ones too (#4538), when pfB-DNS serves. It arms h.expiry to serve them again by the next expiry, with no new read of the platform.
func (h *pfbDNS) serveLeases() {
	if h.doc == nil || h.unread != "" {
		return
	}
	live, wait := liveLeases(slices.Concat(h.doc.DHCP.Leases.V4.Leases, h.doc.DHCP.Leases.V6.Leases), time.Now())
	if h.expiry != nil {
		h.expiry.Stop()
	}
	if wait > 0 {
		h.expiry = time.AfterFunc(wait, func() { h.tell(func(w *wants) { w.leases = true }) })
	}
	h.gateway.SetLocal(local.New((&dnsFacts{h.doc.Facts()}).localRecords(h.plain, live)))
}

// liveLeases are the leases that have not expired at now (one stating no expiry never does), and how long until they are looked
// at again: the first expiry, at most a minute away, so that a wall clock stepped forward ends a lease within a minute; 0 when
// none expires.
func liveLeases(leases []platform.Lease, now time.Time) ([]platform.Lease, time.Duration) {
	live := slices.DeleteFunc(slices.Clone(leases), func(l platform.Lease) bool { return l.Expires != 0 && l.Expires <= now.Unix() })
	var wait time.Duration
	for _, l := range live {
		if l.Expires != 0 {
			d := min(time.Unix(l.Expires, 0).Sub(now), time.Minute)
			if wait == 0 || d < wait {
				wait = d
			}
		}
	}
	return live, wait
}

// merged is next with each failed section keeping the good data the last document gave it (#4448); the first document is taken
// whole. Each failed section is logged when what failed changes.
func (h *pfbDNS) merged(next platform.DNS) *platform.DNS {
	var failed []string
	for _, s := range next.Sections() {
		if !s.Good() {
			failed = append(failed, s.Name+": "+s.Reason)
		}
	}
	if text := strings.Join(failed, "; "); text != h.failed {
		h.failed = text
		if text != "" {
			h.log.Printf("pfB-DNS: the platform cannot give %s; each keeps its last good data", text)
		}
	}
	if last := h.doc; last != nil {
		keep(&next.Interfaces, last.Interfaces)
		keep(&next.Resolver, last.Resolver)
		keep(&next.System, last.System)
		keep(&next.Overrides, last.Overrides)
		keep(&next.ACLs, last.ACLs)
		keep(&next.DHCP.Static, last.DHCP.Static)
		keep(&next.DHCP.Leases.V4, last.DHCP.Leases.V4)
		keep(&next.DHCP.Leases.V6, last.DHCP.Leases.V6)
	}
	return &next
}

// keep has a failed section next take last, when last is good.
func keep[T interface{ Good() bool }](next *T, last T) {
	if !(*next).Good() && last.Good() {
		*next = last
	}
}

// unreadSections names the sections pfB-DNS cannot serve without that have never had good data; "" when it can serve. A lease
// family is never one: a DHCP server that cannot be read must not hold DNS back.
func unreadSections(sections []platform.Named, skip ...string) string {
	var out []string
	for _, s := range sections {
		if !s.Leases && !s.Good() && !slices.Contains(skip, s.Name) {
			out = append(out, s.Name)
		}
	}
	return strings.Join(out, ", ")
}

// readPlatform reads and decodes the platform document.
func (h *pfbDNS) readPlatform(ctx context.Context) (platform.Document, error) {
	raw, err := h.platform.Platform(ctx)
	if err != nil {
		return platform.Document{}, err
	}
	return platform.Decode(raw)
}

// inputs are the settings dnsConfigOf reads, as they are now.
func (h *pfbDNS) inputs() dnsInputs {
	dnsValues := h.projection("dns")
	pfbDNSOn, _ := dnsValues["pfbDnsEnabled"].(bool)
	replyLog, _ := dnsValues["replyLogging"].(bool)
	dnsbl, _ := h.projection("policy/dnsbl")["enabled"].(bool)
	enabled, _ := h.projection("maintenance")["enabled"].(bool)
	return dnsInputs{pfbdns: h.projection("pfbdns"), pfbDNS: pfbDNSOn, replyLogging: replyLog, dnsbl: dnsbl, enabled: enabled}
}

// serveSettings serves the settings Core holds (the DNSBL Control state held takes them while nothing serves, and the next boot reads
// them); false when the decider refuses them.
func (h *pfbDNS) serveSettings() bool {
	_, err := h.gateway.SetSettings(h.dnsSettings())
	if err != nil {
		h.log.Printf("the settings are not served, the ones served stay: %v", err)
	}
	return err == nil
}

// serveData serves, after an Update (reload), the snapshot it wrote (only a new file, or one that did not load: a load holds a second
// generation) with the unexpired unlocks an Update keeps; or the unlocks alone. The next boot reads them all. False when nothing
// served to take the snapshot: booted has the worker look again.
func (h *pfbDNS) serveData(reload bool) bool {
	h.mu.Lock()
	served, ended := h.served, h.loading // a reload that booted asked for, with no Update's end, tries no file again
	h.mu.Unlock()
	held := h.unlocks()
	if snapshot, _ := os.Stat(h.snapshot); reload && snapshot != nil && (served.snapshot == nil || !os.SameFile(snapshot, served.snapshot) ||
		snapshot.ModTime() != served.snapshot.ModTime() || snapshot.Size() != served.snapshot.Size() || ended && !h.snapshotServed()) {
		if !h.gateway.Reload(held) {
			return false
		}
		h.mu.Lock()
		h.served.unlocks, h.served.snapshot = held, snapshot
		h.mu.Unlock()
		return true
	}
	if !slices.Equal(held, served.unlocks) && h.gateway.SetUnlocks(held) {
		h.mu.Lock()
		h.served.unlocks = held
		h.mu.Unlock()
	}
	return true
}

// snapshotServed is whether the serving decider's latest load of the snapshot file succeeded (#4944); false while none serves.
func (h *pfbDNS) snapshotServed() bool {
	st, err := h.gateway.Status()
	return err == nil && st.DNSBL != nil && st.DNSBL.SnapshotServed
}

// reload serves what an Update leaves: the settings Core read again for it, whatever changed config.xml (a restore, an HA sync, a
// script; not only a page that sent SettingsChanged), and the snapshot it wrote. It runs before GetUpdate reports the Update finished,
// so whoever saw that never reads an older snapshotState (#4850).
func (h *pfbDNS) reload() {
	h.tell(func(w *wants) { w.config, w.reload, h.loading = true, true, true })
}

// snapshotState is GetDNSStatus's snapshot (#4850), for the status st read after loading: what became of the snapshot the last Update
// left. Nil while nothing serves the DNSBL.
func snapshotState(loading bool, st dns.Status) any {
	switch {
	case loading:
		return "loading"
	case st.DNSBL == nil:
		return nil
	case st.DNSBL.SnapshotServed:
		return "served"
	}
	return "failed"
}

// noticeAtStop is how long a dismissal may still take once pfB-DNS stops: a stuck platform holds the stop no longer. The
// Outpost's KILL 4 s after TERM ends whatever runs past it.
const noticeAtStop = 2 * time.Second

// notice files the notice which, the forwarder's or pfB-ZTA's, through the platform (an empty text closes it), never holding up the query that caused it.
// A dismissal outlives pfB-DNS's stop by noticeAtStop at most, the forwarder's own at the gateway's stop included, so that the
// notice does not stay on the platform after pfB-DNS has stopped; a text is never filed once the stop has begun, so none lands
// after the dismissal (#4441).
func (h *pfbDNS) notice(which, text string) {
	parent := h.ctx
	if text == "" {
		parent = context.WithoutCancel(parent)
	}
	h.notices.Go(func() {
		ctx, cancel := context.WithTimeout(parent, 20*time.Second)
		defer cancel()
		defer context.AfterFunc(h.ctx, func() { time.AfterFunc(noticeAtStop, cancel) })()
		if err := h.platform.Notice(ctx, which, text); err != nil {
			h.log.Printf("pfB-DNS: the notice could not be filed: %v", err)
		}
	})
}

// The server check (#4410) is bounded so that DNS > Status and a row's live check never hang: each exchange, and the whole check.
const (
	serverCheckExchange = 3 * time.Second
	serverCheckBound    = 8 * time.Second
)

// serverCheckRow is a custom server row CheckUpstreamServers checks instead of the saved servers (#4410): DNS General's check of
// a row as it is typed. It is untrusted: Core refuses what it cannot forward to, and the page checks the hostname's form.
type serverCheckRow struct {
	Transport string `json:"transport"`
	Host      string `json:"host"`
	Address   string `json:"address"`
	RelayURL  string `json:"relay"`
}

// Why a row cannot be checked.
var (
	serverTransport = reason.New("server_transport", "must be normal, auto, doq, doh, dot or odoh")
	serverAddress   = reason.New("server_address", "must be one IPv4 or IPv6 address")
	serverHost      = reason.New("server_host", "must be a DNS hostname, with Encrypted (Auto) or (DoH) optionally with :port")
	serverRelay     = reason.New("server_relay", "must be an HTTPS relay URL without user information, a query, or a fragment")
)

// server is the row's server: a Normal one at one IPv4 or IPv6 address; an encrypted one at such an address, a host name that is no
// IP address (with Encrypted (Auto) or (DoH) optionally with DoH's port), or both.
func (r serverCheckRow) server() (forward.Server, error) {
	refuse := func(field string, why reason.Kind) (forward.Server, error) {
		r := why.With()
		return forward.Server{}, newError(codeInvalidArgument, "the row cannot be checked", fieldError{Field: "row." + field, Message: r.Message, Code: r.Code})
	}
	t, known := dnslisten.Transports[r.Transport]
	if !known {
		return refuse("transport", serverTransport)
	}
	if a, err := netip.ParseAddr(r.Address); r.Address != "" && (err != nil || a.Zone() != "") || r.Address == "" && t == "udp" {
		return refuse("address", serverAddress)
	}
	if t == string(forward.ODoH) {
		if sv, ok := dnslisten.ODoHServer(r.Address, r.Host, r.RelayURL); ok {
			return forwardServer(sv), nil
		}
		if _, err := dnslisten.ODoHRelay(r.RelayURL); err != nil {
			return refuse("relay", serverRelay)
		}
		return refuse("host", serverHost)
	}
	if t == "udp" { // a Normal server is asked at its address alone
		r.Host = ""
	}
	name, _, _ := strings.Cut(r.Host, ":")
	_, ipErr := netip.ParseAddr(name)
	sv, ok := dnslisten.CustomServer(t, strings.TrimSpace(r.Address+" "+r.Host))
	if r.Host == "" && r.Address == "" || ipErr == nil || strings.Count(r.Host, ":") > 1 || !ok {
		return refuse("host", serverHost)
	}
	return forwardServer(sv), nil
}

// platformChanged has pfB-DNS read the platform document again (PlatformChanged), which also hands a renewed certificate
// to the running gateway (#3515): the Outpost tells it, and Core's quarter-hour maintenance does after each run (issue #4599).
func (h *pfbDNS) platformChanged() {
	h.tell(func(w *wants) { w.config = true })
}

// wrap has SettingsChanged and SetTemporaryUnlocks tell pfB-DNS what they changed, once they succeeded, and adds pfB-DNS's own
// methods: PlatformChanged (the platform document changed: read it again, #4448), ClearDNSCache, GetUpstreamState and
// CheckUpstreamServers. SettingsChanged still answers at once, adding the reconfigure generation it started (dnsGeneration): the
// gateway's status reports it applied once pfB-DNS serves what it made, the DNSBL settings included (#4842), which an apply waits for
// before it judges the gateway (#4303).
func (h *pfbDNS) wrap(methods map[string]method) {
	changed := methods["SettingsChanged"]
	reload := changed.call
	changed.call = func(ctx context.Context, params []byte) (any, error) {
		res, err := reload(ctx, params)
		if err != nil {
			return res, err
		}
		var generation uint64
		h.tell(func(w *wants) {
			w.config, w.settings = true, true
			h.asked++
			generation = h.asked
		})
		snap, ok := res.(settings.Snapshot)
		if !ok {
			return res, nil
		}
		return struct {
			settings.Snapshot
			DNSGeneration uint64 `json:"dnsGeneration"`
			DNSInstance   string `json:"dnsInstance"` // the Core the generation belongs to: GetDNSStatus's instance
		}{snap, generation, h.instance}, nil
	}
	methods["SettingsChanged"] = changed
	unlocks := methods["SetTemporaryUnlocks"]
	set := unlocks.call
	unlocks.call = func(ctx context.Context, params []byte) (any, error) {
		res, err := set(ctx, params)
		if err == nil {
			h.tell(func(w *wants) { w.unlocks = true })
		}
		return res, err
	}
	methods["SetTemporaryUnlocks"] = unlocks
	methods["PlatformChanged"] = method{call: func(_ context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		h.platformChanged()
		return struct{}{}, nil
	}}
	// the platform reloads its filter when its time zone changed, which the Schedules are read in
	methods["FilterReloaded"] = methods["PlatformChanged"]
	methods["GetUpstreamState"] = method{call: func(_ context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		st, serving := h.gateway.UpstreamState()
		return struct {
			Serving bool `json:"serving"`
			forward.State
		}{serving, st}, nil
	}}
	methods["CheckUpstreamServers"] = method{call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			Row *serverCheckRow `json:"row"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		var row forward.Server
		if p.Row != nil {
			var err error
			if row, err = p.Row.server(); err != nil {
				return nil, err
			}
		}
		ctx, cancel := context.WithTimeout(ctx, serverCheckBound) // reading the platform document included
		defer cancel()
		doc, err := h.readPlatform(ctx)
		if err != nil {
			return nil, err
		}
		if why := unreadSections(doc.DNS.Sections(), "acls"); why != "" { // the check needs the facts, never the ACL
			return nil, newError(codeUnavailable, "the platform's "+why+" cannot be read")
		}
		f := &dnsFacts{doc.DNS.Facts()}
		servers, boot := f.serversToCheck(h.inputs())
		if p.Row != nil {
			servers = []forward.Server{row}
		}
		return struct {
			Servers []forward.ServerCheck `json:"servers"`
		}{forward.CheckServers(ctx, servers, boot, &tls.Config{MinVersion: tls.VersionTLS12}, serverCheckExchange)}, nil
	}}
	methods["ClearDNSCache"] = method{mutating: true, call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string `json:"requestId"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		return struct {
			Cleared bool `json:"cleared"`
		}{h.gateway.ClearCache()}, nil
	}}
	methods["GetDNSStatus"] = method{call: func(_ context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		h.mu.Lock()
		loading := h.loading // before the status, which is then no older than the load's end
		h.mu.Unlock()
		st, err := h.gateway.Status()
		if err != nil {
			return nil, err
		}
		type zta struct {
			State string `json:"state"`
			Mode  string `json:"mode,omitempty"`
			Error string `json:"error,omitempty"`
		}
		state, mode, refused := h.pinholes.State()
		return struct {
			Instance string `json:"instance"`
			dns.Status
			Snapshot any `json:"snapshot"`
			ZTA      zta `json:"zta"`
		}{h.instance, st, snapshotState(loading, st), zta{state, mode, refused}}, nil
	}}
	methods["DNSBLDisable"] = h.dnsblControl("disable")
	methods["DNSBLEnable"] = h.dnsblControl("enable")
	methods["AddBypass"] = h.dnsblControl("addbypass")
	methods["RemoveBypass"] = h.dnsblControl("removebypass")
}

// dnsblControl is one DNSBL Control method (#4459): command, applied to the serving decider before it answers, or held for the next
// one (#4584): live says which. bypass methods take the client's ip; disable and addbypass take an optional lifetime in seconds,
// 1 to 3600.
func (h *pfbDNS) dnsblControl(command string) method {
	timed := command == "disable" || command == "addbypass"
	bypass := command == "addbypass" || command == "removebypass"
	return method{mutating: true, call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string          `json:"requestId"`
			IP        *string         `json:"ip"`
			Seconds   json.RawMessage `json:"seconds"` // present (null too) or absent
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		args := []string{command}
		if bypass {
			if p.IP == nil {
				return nil, newError(codeInvalidArgument, "the client's address is missing", fieldError{Field: "ip", Message: "required"})
			}
			if _, err := pysem.IPAddress(*p.IP); err != nil {
				return nil, newError(codeInvalidArgument, "the client's address is not an IP address",
					fieldError{Field: "ip", Message: "must be an IPv4 or IPv6 address"})
			}
			ip := *p.IP
			if addr, err := netip.ParseAddr(ip); err == nil {
				if addr.Zone() != "" { // a query's client has no zone (addrKey): a zoned bypass would match another address
					return nil, newError(codeInvalidArgument, "the client's address has a zone",
						fieldError{Field: "ip", Message: "must be an address without a zone"})
				}
				ip = addr.Unmap().String() // the key a query's client is matched on (addrKey)
			}
			args = append(args, ip)
		} else if p.IP != nil {
			return nil, newError(codeInvalidArgument, "the request has a parameter this method does not take",
				fieldError{Field: "ip", Message: "unknown parameter"})
		}
		if p.Seconds != nil {
			if !timed {
				return nil, newError(codeInvalidArgument, "the request has a parameter this method does not take",
					fieldError{Field: "seconds", Message: "unknown parameter"})
			}
			var seconds int
			if json.Unmarshal(p.Seconds, &seconds) != nil || string(p.Seconds) == "null" {
				return nil, newError(codeInvalidArgument, "a parameter has the wrong type",
					fieldError{Field: "seconds", Message: "must be a JSON int"})
			}
			if seconds < 1 || seconds > 3600 {
				return nil, newError(codeInvalidArgument, "the lifetime is out of range",
					fieldError{Field: "seconds", Message: "must be 1 to 3600"})
			}
			args = append(args, strconv.Itoa(seconds))
		}
		applied, live, message, err := h.gateway.Control(args...)
		switch {
		case errors.Is(err, decider.ErrControlOff):
			return nil, newError(codeConflict, err.Error())
		case err != nil:
			return nil, newError(codeUnavailable, err.Error())
		case !applied:
			return nil, newError(codeConflict, message)
		}
		return struct {
			Applied bool   `json:"applied"`
			Live    bool   `json:"live"`
			Message string `json:"message"`
		}{true, live, message}, nil
	}}
}

// newPfbDNS is pfB-DNS in Core: paths are its files, platform its DNS platform driver, binder what binds its sockets (the Outpost, or
// Core's own ownListeners), rows what takes the rows of its logs in their place (nil: nothing), zone the platform's time zone (nil: the process's); it
// serves nothing until its first configure.
func newPfbDNS(ctx context.Context, paths dns.Paths, stateDir string, platform dnsPlatform, binder dns.Binder, st *settings.Store,
	store *resources.Store, events *eventlog.Log, rows func(string, []string), zone func() *time.Location, logger *log.Logger) *pfbDNS {
	ctx, cancel := context.WithCancel(ctx)
	h := &pfbDNS{stateDir: stateDir, snapshot: filepath.Join(stateDir, snapshotFile), settings: st, store: store, platform: platform, events: events, rows: rows, zone: zone, log: logger, ctx: ctx,
		cancel: cancel, done: make(chan struct{}), kick: make(chan struct{}, 1)}
	instance := make([]byte, 16)
	_, _ = rand.Read(instance) // crypto/rand never fails
	h.instance = hex.EncodeToString(instance)
	h.own, _ = binder.(*ownListeners)
	h.gateway = dns.NewGateway(paths, h.source, h.dnsSettings, h.booted, binder, func(text string) { h.notice(settings.NoticeDNS, text) }, logger.Printf)
	h.neighbours = newNeighbours(platform.Neighbours, logger.Printf)
	h.neighbours.changed = func() { h.tell(func(w *wants) { w.exempt = true }) } // a User's MAC address may have a new address
	holes, end := context.WithCancel(context.WithoutCancel(ctx))
	h.endHoles, h.pinholes = end, pinhole.NewKeeper(holes, platform.Pinholes,
		func(client netip.Addr) func() pinhole.Device { return h.neighbours.look(holes, client) }, logger.Printf,
		func(text string) { h.notice(settings.NoticeZTA, text) })
	h.gateway.SetPinholes(h.pinholes.Reply)
	h.tell(func(w *wants) { w.config = true })
	if st != nil {
		st.Refuse(h.refuseClients)
		// issue #4623: every change of the settings Core holds is served, as SettingsChanged serves it, whoever read it
		st.Watch(func() { h.tell(func(w *wants) { w.config, w.settings = true, true }) })
	}
	go h.serve()
	return h
}

// stop stops pfB-DNS: its worker first, waited for, so that nothing it was reading or applying outlives the stop; then the
// gateway, within its budgets, whatever it was doing; then the pinholes, waited for too, as Core's run closes the Outpost link after
// it (#5933); then it waits for the notices filed, the gateway's last among them.
func (h *pfbDNS) stop() {
	h.cancel()
	decider.StopLoading()
	<-h.done
	if h.retry != nil {
		h.retry.Stop()
	}
	if h.expiry != nil {
		h.expiry.Stop()
	}
	if h.exempts != nil {
		h.exempts.Stop()
	}
	h.gateway.Stop()
	h.endHoles()
	h.pinholes.Wait()
	h.notices.Wait()
}

// denied has the clients looked up whose connections were tagged as denied (#5744). The platform knows such an address by now: it had to
// learn its MAC address to answer it, with what the connection reached or with a reject. After a silent drop it may not.
func (h *pfbDNS) denied(events []firewall.Event) {
	if h == nil {
		return
	}
	for _, e := range events {
		if e.Rule.List == link.ZTAList {
			h.pinholes.Denied(e.Source)
		}
	}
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
	}
}

// outpostDNS is the pfSense DNS platform driver: the Outpost answers the platform document (link.Platform), and the settings adapter
// files the notice.
type outpostDNS struct{ *settings.AdapterDNS }

func (outpostDNS) Platform(ctx context.Context) (json.RawMessage, error) {
	return process.Platform(ctx)
}

func (outpostDNS) Neighbours(ctx context.Context) (map[netip.Addr]link.Neighbour, error) {
	return process.Neighbours(ctx)
}

func (outpostDNS) Pinholes(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	return process.Pinholes(ctx, op, c)
}

// fileDNS is the file platform's DNS driver: document is the path of its platform document, and a missing file
// is an error, as absent acls would allow every client; it has no Unbound, and its notices are log lines.
type fileDNS struct {
	document string
	logger   *log.Logger
}

func (f fileDNS) Platform(context.Context) (json.RawMessage, error) {
	return os.ReadFile(f.document)
}

func (f fileDNS) Notice(_ context.Context, _, text string) error {
	if text != "" {
		f.logger.Printf("notice: %s", text)
	}
	return nil
}

func (fileDNS) Neighbours(ctx context.Context) (map[netip.Addr]link.Neighbour, error) {
	return process.Neighbours(ctx)
}

func (fileDNS) Pinholes(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	return process.Pinholes(ctx, op, c)
}
