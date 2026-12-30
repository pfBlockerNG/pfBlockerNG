package dns

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// ACLAction is what the gateway does with a client before asking the decider.
type ACLAction int

const (
	ACLForward ACLAction = iota // allow: let the decider and the upstream answer (and an ACL never set)
	ACLDrop                     // deny: send nothing
	ACLRefuse                   // refuse, or no row names the client and the listener is not open: answer REFUSED
)

func (a ACLAction) String() string {
	switch a {
	case ACLDrop:
		return "drop"
	case ACLRefuse:
		return "refuse"
	}
	return "forward"
}

var aclActions = map[platform.ACLAction]ACLAction{platform.Allow: ACLForward, platform.Refuse: ACLRefuse, platform.Deny: ACLDrop}

// everyClient is the ACL of a platform with none: every client is allowed, and the interfaces pfB-DNS listens on decide who reaches it.
var everyClient = []platform.ACLRow{{Netblock: netip.MustParsePrefix("0.0.0.0/0"), Action: platform.Allow},
	{Netblock: netip.MustParsePrefix("::/0"), Action: platform.Allow}}

// Unbound inserts these `allow` rows beneath the config's (acl_list_apply_cfg), so a broader deny or
// refuse never reaches localhost; being stricter than that would cut off local clients. An equal or more specific row overrides them.
var unboundLocalhost = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

type aclRules struct {
	byPrefix     map[netip.Prefix]ACLAction
	bits4, bits6 []int               // distinct prefix lengths present, longest first
	open         map[netip.Addr]bool // the listener addresses that answer a client no row names (platform.ACLs.OpenListeners)
}

// ACL is who pfB-DNS answers, from the platform document's acls section (#4448): the platform's rows, beneath them Unbound's
// localhost allows, and no row naming a client refuses it, but on an open listener. An ACL never set forwards every client: Core sets it before the gateway
// serves. Lookup is safe alongside Set.
type ACL struct {
	rules atomic.Pointer[aclRules]

	mu       sync.Mutex
	watchers map[*aclWatcher]struct{} // told after each Set that serves rows (watch)
}

type aclWatcher struct{ served func() }

// Set serves s from the next lookup on: loaded, its rows; absent, every client. A failed section changes nothing: Core keeps the
// last good rows, and serves none before it has them. Once the rows serve, every watcher is told, with no lock of the ACL held.
func (a *ACL) Set(s platform.ACLs) {
	switch s.State {
	case platform.Loaded:
		a.rules.Store(newACLRules(s.Rows, s.OpenListeners...))
	case platform.Absent, "":
		a.rules.Store(newACLRules(everyClient))
	default:
		return
	}
	a.mu.Lock()
	watchers := slices.Collect(maps.Keys(a.watchers))
	a.mu.Unlock()
	for _, w := range watchers {
		w.served()
	}
}

// watch has served called after each Set that serves rows, once they serve, until the returned unwatch (safe to call more than
// once). served runs with no lock of the ACL held.
func (a *ACL) watch(served func()) (unwatch func()) {
	w := &aclWatcher{served: served}
	a.mu.Lock()
	if a.watchers == nil {
		a.watchers = map[*aclWatcher]struct{}{}
	}
	a.watchers[w] = struct{}{}
	a.mu.Unlock()
	return func() {
		a.mu.Lock()
		delete(a.watchers, w)
		a.mu.Unlock()
	}
}

// Lookup is LookupAt without a listener: enough to tell a denied client, as only a row denies.
func (a *ACL) Lookup(client netip.Addr) ACLAction { return a.LookupAt(client, netip.Addr{}) }

// LookupAt returns the action of the most specific row matching client. When none does, it is Forward on an open listener, else Refuse,
// as Unbound's interface-action and its default.
func (a *ACL) LookupAt(client, listener netip.Addr) ACLAction {
	rules := a.rules.Load()
	if !client.IsValid() || rules == nil {
		return ACLForward
	}
	return rules.lookup(client.Unmap(), listener.Unmap().WithZone("")) // Addr.Prefix drops any zone of client
}

// listenerDecides reports whether client is refused on some of the listeners it can ask and allowed on others. It can ask those of its
// own IP version, and through a DoH front end (proxied) those of either.
func (a *ACL) listenerDecides(client netip.Addr, proxied bool) bool {
	rules := a.rules.Load()
	if !client.IsValid() || rules == nil {
		return false
	}
	client = client.Unmap()
	for open := range rules.open {
		if proxied || open.Is4() == client.Is4() { // all of them do the same for one client
			return rules.lookup(client, open) != rules.lookup(client, netip.Addr{})
		}
	}
	return false
}

func (r *aclRules) lookup(client, listener netip.Addr) ACLAction {
	bits := r.bits6
	if client.Is4() {
		bits = r.bits4
	}
	for _, b := range bits {
		p, _ := client.Prefix(b)
		if action, ok := r.byPrefix[p]; ok {
			return action
		}
	}
	if r.open[listener] {
		return ACLForward
	}
	return ACLRefuse
}

// newACLRules indexes rows (distinct netblocks; host bits are masked) by prefix length, with Unbound's localhost defaults beneath
// them.
func newACLRules(rows []platform.ACLRow, open ...netip.Addr) *aclRules {
	rules := &aclRules{byPrefix: make(map[netip.Prefix]ACLAction, len(rows)+len(unboundLocalhost)), open: map[netip.Addr]bool{}}
	for _, a := range open {
		rules.open[a.Unmap()] = true
	}
	for _, r := range rows {
		rules.byPrefix[r.Netblock.Masked()] = aclActions[r.Action] // a hand-written dns_platform.json may carry host bits
	}
	for _, p := range unboundLocalhost {
		if _, listed := rules.byPrefix[p]; !listed {
			rules.byPrefix[p] = ACLForward
		}
	}
	var has4, has6 [129]bool
	for p := range rules.byPrefix {
		if p.Addr().Is4() {
			has4[p.Bits()] = true
		} else {
			has6[p.Bits()] = true
		}
	}
	for b := 128; b >= 0; b-- {
		if has4[b] {
			rules.bits4 = append(rules.bits4, b)
		}
		if has6[b] {
			rules.bits6 = append(rules.bits6, b)
		}
	}
	return rules
}
