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
	maxReply  = 256              // addresses taken from one reply, the first ones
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
	open    map[key]*entry
	clients map[netip.Addr]*queue // each client's own pinholes; a client without one is not there
	all     queue
}

type key struct{ client, destination netip.Addr }

// New is an empty Table.
func New() *Table {
	return &Table{open: map[key]*entry{}, clients: map[netip.Addr]*queue{}, all: queue{which: inAll}}
}

// Open opens the addresses of reply's answer to the client it goes to; one that is open already keeps the longer of its two
// times. opened is what was not open before. closed is what has expired by now, for any client, and what made room at a
// limit: the pinholes closest to their expiry, but none of this reply's. No pinhole is in both.
func (t *Table) Open(to netip.Addr, reply []byte, now time.Time) (opened, closed []Pinhole) {
	return t.openAll(to.Unmap().WithZone(""), addresses(reply), now)
}

// openAll is Open of found, each address with the time its record has left.
func (t *Table) openAll(to netip.Addr, found map[netip.Addr]time.Duration, now time.Time) (opened, closed []Pinhole) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var entries []*entry // the reply's, out of the table until there is room
	renewed := map[*entry]bool{}
	for addr, ttl := range found {
		e := &entry{Pinhole: Pinhole{Client: to, Destination: addr, Expires: now.Add(min(ttl, maxTTL) + grace)}}
		if old := t.open[key{to, addr}]; old != nil {
			t.close(old)
			if old.Expires.After(e.Expires) {
				e.Expires = old.Expires
			}
			renewed[e] = true
		}
		entries = append(entries, e)
	}
	closed = t.expired(now)
	for q := t.clients[to]; q != nil && len(q.entries)+len(entries) > maxClient; {
		closed = append(closed, t.close(q.entries[0]))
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

// expire closes what has expired by now.
func (t *Table) expire(now time.Time) []Pinhole {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.expired(now)
}

// expired is expire; t.mu is held.
func (t *Table) expired(now time.Time) (closed []Pinhole) {
	for len(t.all.entries) > 0 && !t.all.entries[0].Expires.After(now) {
		closed = append(closed, t.close(t.all.entries[0]))
	}
	return closed
}

// adopt takes over p, which the firewall had open already, unless the table has it for longer or is at a limit.
func (t *Table) adopt(p Pinhole) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if old := t.open[key{p.Client, p.Destination}]; old != nil {
		if !p.Expires.After(old.Expires) {
			return
		}
		t.close(old)
	}
	q := t.clients[p.Client]
	if len(t.all.entries) < maxTotal && (q == nil || len(q.entries) < maxClient) {
		t.add(&entry{Pinhole: p})
	}
}

// add puts e in the table; t.mu is held.
func (t *Table) add(e *entry) {
	q := t.clients[e.Client]
	if q == nil {
		q = &queue{which: inClient}
		t.clients[e.Client] = q
	}
	t.open[key{e.Client, e.Destination}] = e
	heap.Push(&t.all, e)
	heap.Push(q, e)
}

// close takes e out of the table; t.mu is held.
func (t *Table) close(e *entry) Pinhole {
	q := t.clients[e.Client]
	delete(t.open, key{e.Client, e.Destination})
	heap.Remove(&t.all, e.at[inAll])
	if heap.Remove(q, e.at[inClient]); len(q.entries) == 0 {
		delete(t.clients, e.Client)
	}
	return e.Pinhole
}

// addresses are what a client can connect to by reply's answer, each with the longest TTL it has there: its A and AAAA
// records, and the address hints of its HTTPS and SVCB records. 0.0.0.0 and :: are how a blocked name is answered, and no
// destination, and an error may echo records that the client sent. A malformed record or hint is skipped; what cannot be
// parsed at all ends the search.
func addresses(reply []byte) map[netip.Addr]time.Duration {
	found := map[netip.Addr]time.Duration{}
	var p dnsmessage.Parser
	if h, err := p.Start(reply); err != nil || h.OpCode != 0 || h.RCode != dnsmessage.RCodeSuccess || p.SkipAllQuestions() != nil {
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
			for ; len(raw) > 0 && len(found) < maxReply; raw = raw[size:] {
				a, _ := netip.AddrFromSlice(raw[:size])
				if a = a.Unmap(); !a.IsUnspecified() {
					found[a] = max(found[a], time.Duration(h.TTL)*time.Second)
				}
			}
		}
		hints := func(r dnsmessage.SVCBResource) {
			if r.Priority == 0 { // an alias: clients ignore its parameters (RFC 9460 2.4.2)
				return
			}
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
	if q.entries = q.entries[:last]; last < cap(q.entries)/4 {
		q.entries = slices.Clone(q.entries) // the memory follows what is held, not what once was
	}
	return e
}
