// Package pinhole tracks which addresses each client got in a DNS reply (#5744, pfB-ZTA). A pinhole is the permission for
// one client to connect to one address. The table decides what is open; it opens nothing in a firewall itself.
package pinhole

import (
	"container/heap"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	grace     = 10 * time.Minute // a pinhole outlives its record's TTL by this: applications reuse addresses
	maxTTL    = 24 * time.Hour   // a longer TTL counts as this, Unbound's default limit: the TTL is the remote server's to choose
	maxClient = 4096             // pinholes of one client
	maxTotal  = 65536            // pinholes of all clients
)

// Pinhole lets Client connect to Destination until Expires.
type Pinhole struct {
	Client, Destination netip.Addr
	Expires             time.Time
}

// Table holds the open pinholes in memory. Its methods are safe for concurrent use.
type Table struct {
	mu      sync.Mutex
	clients map[netip.Addr]*client
	all     queue
}

type client struct {
	open  map[netip.Addr]*entry // by destination
	queue queue
}

// New is an empty Table.
func New() *Table { return &Table{clients: map[netip.Addr]*client{}, all: queue{which: inAll}} }

// Open opens the addresses of reply's answer to the client it goes to. An address that is open already stays open for the
// longer of the two times. opened is what is open now and was not before; closed is what has expired by now, for any
// client, and what made room at a limit: the pinholes closest to their expiry, and one of this
// reply's only when it alone has more than a client may have. No pinhole is in both.
func (t *Table) Open(to netip.Addr, reply []byte, now time.Time) (opened, closed []Pinhole) {
	to = to.Unmap().WithZone("")
	found := addresses(reply)
	t.mu.Lock()
	defer t.mu.Unlock()
	var entries []*entry // the reply's, out of the table until there is room
	renewed := map[*entry]bool{}
	for addr, ttl := range found {
		e := &entry{Pinhole: Pinhole{Client: to, Destination: addr, Expires: now.Add(min(ttl, maxTTL) + grace)}}
		if c := t.clients[to]; c != nil && c.open[addr] != nil {
			if old := t.close(c.open[addr]); old.Expires.After(e.Expires) {
				e.Expires = old.Expires
			}
			renewed[e] = true
		}
		entries = append(entries, e)
	}
	for len(t.all.entries) > 0 && !t.all.entries[0].Expires.After(now) {
		closed = append(closed, t.close(t.all.entries[0]))
	}
	if len(entries) > maxClient { // the longest-lived ones
		slices.SortFunc(entries, func(a, b *entry) int { return b.Expires.Compare(a.Expires) })
		for _, e := range entries[maxClient:] {
			if renewed[e] {
				closed = append(closed, e.Pinhole)
			}
		}
		entries = entries[:maxClient]
	}
	for c := t.clients[to]; c != nil && len(c.queue.entries)+len(entries) > maxClient; {
		closed = append(closed, t.close(c.queue.entries[0]))
	}
	for len(t.all.entries)+len(entries) > maxTotal {
		closed = append(closed, t.close(t.all.entries[0]))
	}
	for _, e := range entries {
		t.add(e)
		if !renewed[e] {
			opened = append(opened, e.Pinhole)
		}
	}
	return opened, closed
}

// add puts e in the table; t.mu is held.
func (t *Table) add(e *entry) {
	c := t.clients[e.Client]
	if c == nil {
		c = &client{open: map[netip.Addr]*entry{}, queue: queue{which: inClient}}
		t.clients[e.Client] = c
	}
	c.open[e.Destination] = e
	heap.Push(&t.all, e)
	heap.Push(&c.queue, e)
}

// close takes e out of the table; t.mu is held.
func (t *Table) close(e *entry) Pinhole {
	c := t.clients[e.Client]
	heap.Remove(&t.all, e.at[inAll])
	heap.Remove(&c.queue, e.at[inClient])
	if delete(c.open, e.Destination); len(c.open) == 0 {
		delete(t.clients, e.Client)
	}
	return e.Pinhole
}

// addresses are what a client can connect to by reply's answer, each with the longest TTL it has there: its A and AAAA
// records, and the address hints of its HTTPS and SVCB records. 0.0.0.0 and :: are how a blocked name is answered, and no
// destination. A malformed record or hint is skipped; what cannot be parsed at all ends the search.
func addresses(reply []byte) map[netip.Addr]time.Duration {
	found := map[netip.Addr]time.Duration{}
	var p dnsmessage.Parser
	if _, err := p.Start(reply); err != nil || p.SkipAllQuestions() != nil {
		return found
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return found
		}
		add := func(raw []byte, size int) {
			if len(raw)%size != 0 {
				return
			}
			for ; len(raw) > 0; raw = raw[size:] {
				a, _ := netip.AddrFromSlice(raw[:size])
				if a = a.Unmap(); !a.IsUnspecified() {
					found[a] = max(found[a], time.Duration(h.TTL)*time.Second)
				}
			}
		}
		hints := func(r dnsmessage.SVCBResource) {
			v4, _ := r.GetParam(dnsmessage.SVCParamIPv4Hint)
			add(v4, 4)
			v6, _ := r.GetParam(dnsmessage.SVCParamIPv6Hint)
			add(v6, 16)
		}
		if h.Class == dnsmessage.ClassINET {
			switch h.Type {
			case dnsmessage.TypeA, dnsmessage.TypeAAAA: // raw: AResource reads 4 bytes even of a shorter record
				size := 4
				if h.Type == dnsmessage.TypeAAAA {
					size = 16
				}
				if r, err := p.UnknownResource(); err == nil {
					if len(r.Data) == size {
						add(r.Data, size)
					}
					continue
				}
			case dnsmessage.TypeHTTPS:
				if r, err := p.HTTPSResource(); err == nil {
					hints(r.SVCBResource)
					continue
				}
			case dnsmessage.TypeSVCB:
				if r, err := p.SVCBResource(); err == nil {
					hints(r)
					continue
				}
			}
		}
		if p.SkipAnswer() != nil {
			return found
		}
	}
}

// entry is a pinhole and its place in the two queues that hold it.
type entry struct {
	Pinhole
	at [2]int // by queue.which
}

const (
	inAll = iota
	inClient
)

// queue is a heap of entries, the one closest to its expiry first.
type queue struct {
	which   int
	entries []*entry
}

func (q *queue) Len() int           { return len(q.entries) }
func (q *queue) Less(i, j int) bool { return q.entries[i].Expires.Before(q.entries[j].Expires) }
func (q *queue) Swap(i, j int) {
	q.entries[i], q.entries[j] = q.entries[j], q.entries[i]
	q.entries[i].at[q.which], q.entries[j].at[q.which] = i, j
}
func (q *queue) Push(x any) {
	e := x.(*entry)
	e.at[q.which] = len(q.entries)
	q.entries = append(q.entries, e)
}
func (q *queue) Pop() any {
	last := len(q.entries) - 1
	e := q.entries[last]
	q.entries[last] = nil
	q.entries = q.entries[:last]
	return e
}
