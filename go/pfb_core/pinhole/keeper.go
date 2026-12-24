package pinhole

import (
	"context"
	"maps"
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
	askWait   = 4 * time.Minute // bounds one request, past the Outposts' own bounds: one given up on would still run
	retryMost = time.Minute     // a failing Outpost is asked again after a second, then after twice as long each time, up to this
)

// Keeper keeps the firewall's pinholes as its table has them. One request runs at a time and takes all that changed meanwhile. After
// a failed one it sends the whole table, as nothing tells what the firewall still has.
type Keeper struct {
	ask  func(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error)
	logf func(string, ...any)
	kick chan struct{} // there is something to ask for
	on   atomic.Bool   // table is not nil
	done chan struct{} // closed once run has returned

	mu         sync.Mutex
	interfaces []string
	monitor    bool
	table      *Table            // nil: off
	next       string            // the operation to come before any patch; "": none
	changed    map[key]bool      // what a patch has to open or close
	held       map[key]time.Time // what the firewall confirmed, and until when it holds it; nothing that a request on its way may close
	waiting    []*waiting        // the replies that wait
	failed     bool              // the last request failed: no reply waits for the next
	late       bool              // a reply waited in vain, and no request succeeded since: no other waits
	known      bool              // an interface was protected, or an off was carried out, in this run
}

// waiting is a reply that waits until the firewall holds pairs.
type waiting struct {
	pairs []key
	done  chan struct{}
}

// NewKeeper is a Keeper that asks the Outpost with ask, off until Protect, and works until ctx ends. What is open then stays open:
// the next Core takes it over.
func NewKeeper(ctx context.Context, ask func(context.Context, string, link.PinholeChange) ([]link.Pinhole, error), logf func(string, ...any)) *Keeper {
	k := &Keeper{ask: ask, logf: logf, kick: make(chan struct{}, 1), done: make(chan struct{}), changed: map[key]bool{}, held: map[key]time.Time{}}
	go k.run(ctx)
	return k
}

// Wait returns once the Keeper has stopped after its ctx ended: no request is in progress then, and none follows.
func (k *Keeper) Wait() { <-k.done }

// Protect has the clients on interfaces (none: off) protected, and with monitor what pfB-ZTA would deny logged. It never waits.
func (k *Keeper) Protect(interfaces []string, monitor bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case len(interfaces) == 0:
		if k.known && k.table == nil {
			return
		}
		k.table, k.next = nil, link.PinholesReplace
		clear(k.changed)
		clear(k.held)
		k.release()
	case k.table == nil:
		k.table, k.next = New(), link.PinholesList
	case !slices.Equal(k.interfaces, interfaces) || k.monitor != monitor:
		if k.next == "" {
			k.next = link.PinholesReplace
		}
	}
	if len(interfaces) > 0 {
		k.known = true
	}
	k.interfaces, k.monitor = slices.Clone(interfaces), monitor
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
	maps.DeleteFunc(found, func(a netip.Addr, _ time.Duration) bool { return a.Is4() != client.Is4() }) // no connection has both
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
	if len(missing) == 0 || k.failed || k.late {
		return nil
	}
	w := &waiting{missing, make(chan struct{})}
	k.waiting = append(k.waiting, w)
	time.AfterFunc(replyWait, func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.late = k.late || slices.Contains(k.waiting, w)
		k.end(func(other *waiting) bool { return other == w })
	})
	return w.done
}

// close has a patch close what the table closed; k.mu is held.
func (k *Keeper) close(closed []Pinhole) {
	for _, c := range closed {
		k.changed[key{c.Client, c.Destination}] = true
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
	defer close(k.done)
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
			r.change.Monitor = k.monitor
			for p, e := range k.table.open {
				r.open(p, e.Expires, now)
			}
		}
		clear(k.changed)
		clear(k.held)
	case r.op == "" && len(k.changed) > 0:
		r.op = link.PinholesPatch
		for p := range k.changed {
			if e := k.table.open[p]; e != nil {
				r.open(p, e.Expires, now)
			} else {
				delete(k.held, p)
				r.change.Close = append(r.change.Close, link.Pinhole{Client: p.client, Destination: p.destination})
			}
		}
		clear(k.changed)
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
	k.known, k.late = true, false
	if k.failed {
		k.failed = false
		k.logf("pfB-ZTA: the firewall has the pinholes again")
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
			k.table.adopt(Pinhole{Client: p.Client, Destination: p.Destination, Expires: now.Add(left)})
		}
		k.next = link.PinholesReplace
	case link.PinholesReplace:
		k.held = r.until
	case link.PinholesPatch:
		for p, until := range r.until {
			k.held[p] = until
		}
	}
	now := time.Now()
	k.end(func(w *waiting) bool { // a pair that the table closed meanwhile is not waited for
		return !slices.ContainsFunc(w.pairs, func(p key) bool { return !k.held[p].After(now) && k.table.open[p] != nil })
	})
}

// refused has the request that failed followed by one that sends the whole; k.mu is held.
func (k *Keeper) refused(r *request, err error) {
	if r.table == nil && !k.known { // an earlier run's leftover, which is not sure to exist: tried again without a word
		k.next = link.PinholesReplace
		return
	}
	if r.op != link.PinholesPatch && !k.failed {
		k.failed = true
		k.logf("pfB-ZTA: the firewall does not take the pinholes, which is tried again: %v", err)
	}
	if k.failed {
		k.release()
	}
	switch {
	case r.op == link.PinholesList && k.table != nil:
		k.next = link.PinholesList // a replace would take away the pinholes that were not read yet
	case k.next == "":
		k.next = link.PinholesReplace
	}
}
