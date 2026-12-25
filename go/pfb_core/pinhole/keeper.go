package pinhole

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const (
	replyWait = 250 * time.Millisecond // how long a reply waits for the firewall at most
	// spare is how much longer than Core the firewall holds a pinhole: Core closes each one itself, and a repeated lookup asks for
	// nothing until its time passes what the firewall holds.
	spare      = 5 * time.Minute
	askWait    = 4 * time.Minute // bounds one request, past the Outposts' own bounds: one given up on would still run
	maxOpening = 1024            // replies whose addresses are being opened at once
	tellAfter  = 4               // failures in a row, some seconds, before the user is told: one beside a filter reload passes at once
	retryMost  = time.Minute     // a failing Outpost is asked again after a second, then after twice as long each time, up to this
)

// What became of the rules that the firewall is to have, as State tells.
const (
	StateOff     = "off"     // none are wanted, and the firewall has none
	StatePending = "pending" // on their way, or it is not known yet who is exempt
	StateOn      = "on"
	StateRefused = "refused" // tried again
)

// Keeper keeps the firewall's pinholes as its table has them. One request runs at a time and takes all that changed meanwhile. After
// a failed one it sends the whole table, as nothing tells what the firewall still has.
type Keeper struct {
	ask     func(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error)
	look    func(client netip.Addr) func() Device
	logf    func(string, ...any)
	tell    func(text string)
	kick    chan struct{} // there is something to ask for
	denied  chan netip.Addr
	opening chan struct{}  // holds a token for each reply that open works on
	on      atomic.Bool    // table is not nil
	work    sync.WaitGroup // what may use the Outpost link: run, and what looks at the neighbours

	order   sync.Mutex // taken before mu: devices are told and applied one at a time, and Reply does not wait for a big neighbour table
	mu      sync.Mutex
	now     Protection
	table   *Table            // nil: off
	next    string            // the operation to come before any patch; "": none
	changed map[key]bool      // what a patch has to open or close
	held    map[key]time.Time // what the firewall confirmed, and until when it holds it; nothing that a request on its way may close
	waiting []*waiting        // the replies that wait
	fails   int               // how many requests failed in a row, but patches; while any did, no reply waits
	why     string            // why the last one did
	told    bool              // the user was told something in this run
	set     bool              // the firewall has the rules of now
	late    bool              // a reply waited in vain, and no request succeeded since: no other waits
	known   bool              // an interface was protected, or an off was carried out, in this run
}

// Protection is whose clients pfB-ZTA protects, and what of theirs it never denies. Interfaces are named as the firewall names them.
type Protection struct {
	Interfaces []string // whose clients are protected; none: off
	// the clients of whom what is denied is logged, and those of whom it is rejected and logged; of the others it is tagged only
	Monitor, Enforce []netip.Prefix
	// Unprotected are the interfaces whose clients are known not to be: their replies wait for nothing and open nothing, but for those who share
	Unprotected []string
	Internal    []string // the interfaces whose networks are never denied
	// InternalAddresses are those of Internal: an Outpost may look up their networks when it gets a replace only, so a change of them is one
	InternalAddresses []string
	ExemptTo          []netip.Prefix // destinations never denied
	ExemptFrom        []netip.Prefix // clients never denied
	Exempt            []link.PinholeExemption
	Shared            []link.PinholeShare // clients to whom a lookup by any of them opens too
	Bypassed          []netip.Prefix      // but not one from these addresses: no policy applies to them, so blocked names are answered
	Unsettled         bool                // what depends on the client is not known yet: the firewall keeps what it has until it is
}

// waiting is a reply that waits until the firewall holds pairs; nil: its client's device is not looked up yet.
type waiting struct {
	pairs []key
	done  chan struct{}
}

// NewKeeper is a Keeper that asks the Outpost with ask, off until Protect, and works until ctx ends. What is open then stays open:
// the next Core takes it over. look looks up the device that holds a client's address, and may wait for the platform. What it returns tells
// the device, with that address first, and does not wait: called one at a time, none tells an older state than the one before. tell, which must not wait, tells the user that the firewall refuses the rules, and "" that it no longer does.
func NewKeeper(ctx context.Context, ask func(context.Context, string, link.PinholeChange) ([]link.Pinhole, error), look func(netip.Addr) func() Device,
	logf func(string, ...any), tell func(text string)) *Keeper {
	k := &Keeper{ask: ask, look: look, logf: logf, tell: tell, kick: make(chan struct{}, 1), denied: make(chan netip.Addr, 64), opening: make(chan struct{}, maxOpening), changed: map[key]bool{}, held: map[key]time.Time{}}
	k.work.Go(func() { k.run(ctx) })
	k.work.Go(func() {
		for {
			select {
			case client := <-k.denied:
				k.open(client, nil, nil)
			case <-ctx.Done():
				return
			}
		}
	})
	return k
}

// Wait returns once the Keeper has stopped after its ctx ended: no request and no look is in progress then, and none follows
// without another Reply.
func (k *Keeper) Wait() { k.work.Wait() }

// Protect has the firewall protect what p says from now on. It keeps p, and never waits.
func (k *Keeper) Protect(p Protection) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case len(p.Interfaces) == 0:
		if k.known && k.table == nil {
			return
		}
		k.table, k.next = nil, link.PinholesReplace
		clear(k.changed)
		clear(k.held)
		k.release()
	case k.table == nil:
		k.table, k.next = New(), link.PinholesList
	case !reflect.DeepEqual(k.now, p):
		if k.next == "" {
			k.next = link.PinholesReplace
		}
	}
	if len(p.Interfaces) > 0 {
		k.known = true
	}
	k.set = k.set && k.next == ""
	k.now = p
	k.on.Store(k.table != nil)
	k.wake()
}

// State is what became of the rules, the mode of those that are on, and why the firewall refuses them while it does.
func (k *Keeper) State() (state, mode, refused string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.fails > 0 && !(k.now.Unsettled && k.next == link.PinholesReplace): // that one waits
		return StateRefused, "", k.why
	case !k.set:
		return StatePending, "", ""
	case k.table == nil:
		return StateOff, "", ""
	}
	return StateOn, k.now.mode(), ""
}

// mode is the strongest mode that a client has who is not exempt: enforce, monitor or tag, or off without one.
func (p Protection) mode() string {
	has := func(clients []netip.Prefix) bool {
		var left netipx.IPSetBuilder
		for _, n := range clients {
			left.AddPrefix(n)
		}
		for _, n := range p.ExemptFrom {
			left.RemovePrefix(n)
		}
		set, _ := left.IPSet() // it fails for a prefix that is not valid only
		return len(set.Ranges()) > 0
	}
	switch {
	case has(p.Enforce):
		return "enforce"
	case has(p.Monitor):
		return "monitor"
	case has(link.Everyone()):
		return "tag"
	}
	return "off"
}

// Reply opens the addresses in reply's answer to client, for all addresses of its device and all who share with it, and does not wait for it unless
// maxOpening others are being opened. The reply is to be sent once the channel it returns is closed, replyWait later at the latest; nil: at once.
func (k *Keeper) Reply(client netip.Addr, reply []byte) <-chan struct{} {
	if client = client.Unmap().WithZone(""); !k.on.Load() || !client.IsValid() || client.IsLoopback() {
		return nil
	}
	found := addresses(reply)
	if len(found) == 0 {
		return nil
	}
	k.opening <- struct{}{}
	open := func(w *waiting) {
		k.open(client, found, w)
		<-k.opening
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fails > 0 || k.late {
		k.work.Go(func() { open(nil) })
		return nil
	}
	w := &waiting{done: make(chan struct{})}
	k.waiting = append(k.waiting, w)
	time.AfterFunc(replyWait, func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.late = k.late || w.pairs != nil && slices.Contains(k.waiting, w)
		k.end(func(other *waiting) bool { return other == w })
	})
	k.work.Go(func() { open(w) })
	return w.done
}

// Denied has client, whose connection the firewall denied, get what its device has open, if Core did not know the address as one of
// that device yet: a device takes a new IPv6 address without a lookup over it. It never waits: with too many at once, one is left for
// its next connection.
func (k *Keeper) Denied(client netip.Addr) {
	select {
	case k.denied <- client.Unmap().WithZone(""):
	default:
	}
}

// open opens found to client's device and to those who share with client, and has w, unless it is nil, wait for the firewall. No router forwards what comes from a link-local
// address: that one counts only while it is all that is known of a device.
func (k *Keeper) open(client netip.Addr, found map[netip.Addr]time.Duration, w *waiting) {
	tell := k.look(client)
	k.order.Lock()
	defer k.order.Unlock()
	to := tell()
	routed := slices.DeleteFunc(slices.Clone(to.Addresses), netip.Addr.IsLinkLocalUnicast)
	if len(routed) > 0 || to.MAC == "" {
		to.Addresses = routed
	}
	asks := []netip.Addr{client}
	holds := func(n netip.Prefix) bool { return slices.ContainsFunc(asks, n.Contains) }
	if client.IsLinkLocalUnicast() { // no network of clients has one; the device's others stand for it
		asks = routed
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	bypassed := slices.ContainsFunc(k.now.Bypassed, func(n netip.Prefix) bool { return n.Contains(client) })
	var all []Device
	if len(to.Addresses) > 0 && !slices.Contains(k.now.Unprotected, to.Interface) {
		all = append(all, to)
	}
	for _, s := range k.now.Shared { // also from an interface that is not protected: a downstream resolver can be on one
		if len(found) > 0 && !bypassed && slices.ContainsFunc(s.From, holds) {
			all = append(all, Device{Shared: s.ID})
		}
	}
	if k.table == nil {
		all = nil
	}
	now := time.Now()
	for _, to := range all {
		touched, closed := k.table.openFor(to, found, now)
		k.close(closed)
		for _, p := range touched {
			until := k.held[p]
			if until.Before(k.table.until(p)) {
				k.changed[p] = true
			}
			if w != nil && !until.After(now) {
				w.pairs = append(w.pairs, p)
			}
		}
	}
	if len(k.changed) > 0 {
		k.wake()
	}
	if w != nil && len(w.pairs) == 0 {
		k.end(func(other *waiting) bool { return other == w })
	}
}

// close has a patch close what the table closed; k.mu is held.
func (k *Keeper) close(closed []key) {
	for _, p := range closed {
		k.changed[p] = true
	}
}

// end lets the waiting replies that over names go; k.mu is held.
func (k *Keeper) end(over func(*waiting) bool) {
	k.waiting = slices.DeleteFunc(k.waiting, func(w *waiting) bool {
		if !over(w) {
			return false
		}
		close(w.done)
		return true
	})
}

func (k *Keeper) release() { k.end(func(*waiting) bool { return true }) }

func (k *Keeper) wake() {
	select {
	case k.kick <- struct{}{}:
	default:
	}
}

// run asks for one operation after the other until ctx ends.
func (k *Keeper) run(ctx context.Context) {
	var pause time.Duration
	for ctx.Err() == nil {
		r, sleep := k.take(time.Now())
		if r == nil {
			timer := time.NewTimer(sleep)
			select {
			case <-ctx.Done():
			case <-k.kick:
			case <-timer.C:
			}
			timer.Stop()
			continue
		}
		asking, cancel := context.WithTimeout(ctx, askWait)
		open, err := k.ask(asking, r.op, r.change)
		cancel()
		if ctx.Err() != nil {
			return
		}
		k.took(r, open, err)
		if err == nil {
			pause = 0
			continue
		}
		if r.op == link.PinholesPatch { // the firewall may only have lost what was set up: the replace after it tells
			continue
		}
		pause = min(max(2*pause, time.Second), retryMost)
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// request is one operation as it is sent: until is what the firewall holds once it is carried out, for the pairs it opens.
type request struct {
	op     string
	change link.PinholeChange
	table  *Table
	until  map[key]time.Time
}

// take is the next request; nil when there is nothing to ask for before sleep is over.
func (k *Keeper) take(now time.Time) (r *request, sleep time.Duration) {
	k.mu.Lock()
	defer k.mu.Unlock()
	r = &request{op: k.next, table: k.table, until: map[key]time.Time{}}
	if k.table != nil {
		k.close(k.table.expire(now))
	}
	switch {
	case r.op == link.PinholesReplace && k.table != nil && k.now.Unsettled:
		return nil, time.Hour
	case r.op == link.PinholesReplace:
		if k.table != nil {
			k.table.retain(k.now.Shared)
			r.change = link.PinholeChange{Interfaces: k.now.Interfaces, Monitor: k.now.Monitor, Enforce: k.now.Enforce, Internal: k.now.Internal,
				ExemptTo: k.now.ExemptTo, ExemptFrom: k.now.ExemptFrom, Exempt: k.now.Exempt, Shared: k.now.Shared}
			for p := range k.table.Pinholes() {
				r.open(key{p.Shared, p.Client, p.Destination}, p.Expires, now)
			}
		}
		clear(k.changed)
		clear(k.held)
	case r.op == "" && len(k.changed) > 0:
		r.op = link.PinholesPatch
		for p := range k.changed {
			if until := k.table.until(p); !until.IsZero() {
				r.open(p, until, now)
			} else {
				delete(k.held, p)
				r.change.Close = append(r.change.Close, link.Pinhole{Client: p.client, Shared: p.shared, Destination: p.destination})
			}
		}
		clear(k.changed)
	case r.op == "":
		sleep = time.Hour
		if k.table != nil && len(k.table.all.entries) > 0 { // those that end within a second close together
			sleep = max(k.table.all.entries[0].expires.Sub(now), time.Second)
		}
		return nil, sleep
	}
	k.next = ""
	return r, 0
}

// open adds the pair p, open until expires, to the request.
func (r *request) open(p key, expires, now time.Time) {
	left := expires.Sub(now) + spare
	r.change.Open = append(r.change.Open, link.Pinhole{Client: p.client, Shared: p.shared, Destination: p.destination, Seconds: int(left/time.Second) + 1})
	r.until[p] = now.Add(left)
}

// took records what became of r: open is what a list answered.
func (k *Keeper) took(r *request, open []link.Pinhole, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil {
		k.refused(r, err)
		return
	}
	k.known, k.late = true, false
	if r.op == link.PinholesReplace { // a list says nothing of the rules
		if k.fails > 0 {
			k.logf("pfB-ZTA: the firewall has the pinholes again")
		}
		// the first success says it too: an earlier Core may have told of a refusal and crashed
		if k.fails >= tellAfter || !k.told {
			k.told = true
			k.tell("")
		}
		k.fails = 0
	}
	if r.table != k.table { // it was turned off or on meanwhile, and what comes next replaces all of it
		return
	}
	switch r.op {
	case link.PinholesList:
		now := time.Now()
		for _, p := range open {
			left := time.Duration(p.Seconds)*time.Second - spare
			if p.Seconds == 0 { // pf keeps no time: the longest that it can have been opened for
				left = maxTTL + grace
			}
			k.table.adopt(Pinhole{Client: p.Client, Shared: p.Shared, Destination: p.Destination, Expires: now.Add(left)})
		}
		k.next = link.PinholesReplace
	case link.PinholesReplace:
		k.held, k.set = r.until, k.next == ""
	case link.PinholesPatch:
		for p, until := range r.until {
			k.held[p] = until
		}
	}
	now := time.Now()
	k.end(func(w *waiting) bool { // a pair that the table closed meanwhile is not waited for
		return w.pairs != nil && !slices.ContainsFunc(w.pairs, func(p key) bool { return !k.held[p].After(now) && !k.table.until(p).IsZero() })
	})
}

// refused has the request that failed followed by one that sends the whole; k.mu is held.
func (k *Keeper) refused(r *request, err error) {
	if r.table == nil && !k.known { // an earlier run's leftover, which is not sure to exist: tried again without a word
		k.next = link.PinholesReplace
		return
	}
	if k.set = false; r.op != link.PinholesPatch {
		k.why = err.Error()
		switch k.fails++; k.fails {
		case 1:
			k.logf("pfB-ZTA: the firewall does not take the pinholes, which is tried again: %v", err)
		case tellAfter:
			k.told = true
			k.tell("The firewall refuses the rules of Zero Trust, so it does not work as set, and Enforce may block connections that it should allow. " +
				"The pfBlockerNG service keeps trying. The error: " + k.why)
		}
		k.release()
	}
	switch {
	case r.op == link.PinholesList && k.table != nil:
		k.next = link.PinholesList // a replace would take away the pinholes that were not read yet
	case k.next == "":
		k.next = link.PinholesReplace
	}
}
