package pinhole

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const (
	replyWait = 250 * time.Millisecond // how long a reply waits for the firewall at most
	// spare is how much longer than Core the firewall holds a pinhole: Core closes each one itself, and a repeated lookup asks for
	// nothing until its time passes what the firewall holds.
	spare     = 5 * time.Minute
	askWait   = time.Minute // bounds one request, far past what any takes
	retryMost = time.Minute // a failing Outpost is asked again after a second, then after twice as long each time, up to this
)

// Keeper keeps the firewall's pinholes as its table has them. One request runs at a time and takes all that changed meanwhile. After
// a failed one it sends the whole table, as nothing tells what the firewall still has.
type Keeper struct {
	ask  func(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error)
	logf func(string, ...any)
	kick chan struct{} // there is something to ask for
	on   atomic.Bool   // table is not nil

	mu         sync.Mutex
	interfaces []string
	table      *Table            // nil: off
	next       string            // the operation to come before any patch; "": none
	check      bool              // ask for a patch even without a change: it fails when the firewall lost what was set up
	changed    map[key]bool      // what a patch has to open or close
	held       map[key]time.Time // what the firewall confirmed, and until when it holds it
	waiting    []*waiting        // the replies that wait
	failed     bool              // the last request failed: no reply waits for the next
	known      bool              // an interface was protected, or an off was sent, in this run
}

// waiting is a reply that waits until the firewall holds pairs.
type waiting struct {
	pairs []key
	done  chan struct{}
}

// NewKeeper is a Keeper that asks the Outpost with ask, off until Protect, and works until ctx ends. What is open then stays open:
// the next Core takes it over.
func NewKeeper(ctx context.Context, ask func(context.Context, string, link.PinholeChange) ([]link.Pinhole, error), logf func(string, ...any)) *Keeper {
	k := &Keeper{ask: ask, logf: logf, kick: make(chan struct{}, 1), changed: map[key]bool{}, held: map[key]time.Time{}}
	go k.run(ctx)
	return k
}

// Protect has the clients on interfaces (none: off) protected. The interfaces of the last call again have the Keeper find out
// whether the firewall still has what it holds. It never waits.
func (k *Keeper) Protect(interfaces []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case len(interfaces) == 0:
		if k.known && k.table == nil {
			return
		}
		k.table, k.next, k.check = nil, link.PinholesReplace, false
		clear(k.changed)
		clear(k.held)
		k.release()
	case k.table == nil:
		k.table, k.next = New(), link.PinholesList
	case !slices.Equal(k.interfaces, interfaces):
		if k.next == "" {
			k.next = link.PinholesReplace
		}
	default:
		k.check = true
	}
	if len(interfaces) > 0 {
		k.known = true
	}
	k.interfaces = slices.Clone(interfaces)
	k.on.Store(k.table != nil)
	k.wake()
}

// Reply opens the addresses in reply's answer to client. The reply is to be sent once the channel it returns is closed, replyWait
// later at the latest; nil: at once.
func (k *Keeper) Reply(client netip.Addr, reply []byte) <-chan struct{} {
	if client = client.Unmap().WithZone(""); !k.on.Load() || !client.IsValid() || client.IsLoopback() {
		return nil
	}
	found := addresses(reply)
	if len(found) == 0 {
		return nil
	}
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.table == nil {
		return nil
	}
	_, closed := k.table.openAll(client, found, now)
	k.close(closed)
	var missing []key
	for destination := range found {
		p := key{client, destination}
		if !matches(p) {
			continue
		}
		until := k.held[p]
		if until.Before(k.table.open[p].Expires) {
			k.changed[p] = true
		}
		if !until.After(now) {
			missing = append(missing, p)
		}
	}
	if len(k.changed) > 0 {
		k.wake()
	}
	if len(missing) == 0 || k.failed {
		return nil
	}
	w := &waiting{missing, make(chan struct{})}
	k.waiting = append(k.waiting, w)
	time.AfterFunc(replyWait, func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.end(func(other *waiting) bool { return other == w })
	})
	return w.done
}

// matches is whether a connection can have p: its two addresses are of one family.
func matches(p key) bool { return p.client.Is4() == p.destination.Is4() }

// close has a patch close what the table closed; k.mu is held.
func (k *Keeper) close(closed []Pinhole) {
	for _, c := range closed {
		if p := (key{c.Client, c.Destination}); matches(p) {
			k.changed[p] = true
		}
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
	case r.op == link.PinholesReplace:
		r.change.Interfaces = k.interfaces
		if k.table != nil {
			for p, e := range k.table.open {
				r.open(p, e.Expires, now)
			}
		}
		clear(k.changed)
		k.check = false
	case r.op == "" && (len(k.changed) > 0 || k.check):
		r.op = link.PinholesPatch
		for p := range k.changed {
			if e := k.table.open[p]; e != nil {
				r.open(p, e.Expires, now)
			} else {
				r.change.Close = append(r.change.Close, link.Pinhole{Client: p.client, Destination: p.destination})
			}
		}
		clear(k.changed)
		k.check = false
	case r.op == "":
		sleep = time.Hour
		if k.table != nil && len(k.table.all.entries) > 0 { // those that end within a second close together
			sleep = max(k.table.all.entries[0].Expires.Sub(now), time.Second)
		}
		return nil, sleep
	}
	k.next = ""
	return r, 0
}

// open adds the pair p, open until expires, to the request.
func (r *request) open(p key, expires, now time.Time) {
	if !matches(p) {
		return
	}
	left := expires.Sub(now) + spare
	r.change.Open = append(r.change.Open, link.Pinhole{Client: p.client, Destination: p.destination, Seconds: int(left/time.Second) + 1})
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
	k.known = true
	if k.failed {
		k.failed = false
		k.logf("pfB-ZTA: the firewall has the pinholes again")
	}
	if r.table != k.table { // it was turned off or on meanwhile, and what comes next replaces all of it
		return
	}
	switch r.op {
	case link.PinholesList:
		if k.table == nil {
			return
		}
		now := time.Now()
		for _, p := range open {
			left := time.Duration(p.Seconds) * time.Second
			if left <= 0 { // pf keeps no time: the longest that it can have been opened for
				left = maxTTL + grace
			}
			k.table.adopt(Pinhole{Client: p.Client, Destination: p.Destination, Expires: now.Add(left)})
		}
		k.next = link.PinholesReplace
	case link.PinholesReplace:
		k.held = r.until
	case link.PinholesPatch:
		for _, p := range r.change.Close {
			delete(k.held, key{p.Client, p.Destination})
		}
		for p, until := range r.until {
			k.held[p] = until
		}
	}
	now := time.Now()
	k.end(func(w *waiting) bool {
		return !slices.ContainsFunc(w.pairs, func(p key) bool { return !k.held[p].After(now) })
	})
}

// refused has the request that failed followed by one that sends the whole; k.mu is held.
func (k *Keeper) refused(r *request, err error) {
	if r.table == nil && !k.known { // nothing was protected in this run, and an earlier one's leftover is not sure to exist
		k.known = true
		return
	}
	if r.op != link.PinholesPatch && !k.failed {
		k.failed = true
		k.logf("pfB-ZTA: the firewall does not take the pinholes, which is tried again: %v", err)
	}
	if k.failed {
		k.release()
	}
	clear(k.held)
	switch {
	case r.op == link.PinholesList && k.table != nil:
		k.next = link.PinholesList // a replace would take away the pinholes that were not read yet
	case k.next == "":
		k.next = link.PinholesReplace
	}
}
