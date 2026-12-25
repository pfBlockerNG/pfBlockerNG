// Package pinhole tracks which addresses each device got in a DNS reply (#5744, pfB-ZTA). A pinhole is the permission for
// one client address to connect to one address; a lookup opens it for every address of the client's device. The table decides what is
// open; it opens nothing in a firewall itself.
package pinhole

import (
	"container/heap"
	"iter"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const (
	grace    = 10 * time.Minute // a pinhole outlives its record's TTL by this: applications reuse addresses
	maxTTL   = 24 * time.Hour   // a longer TTL counts as this, Unbound's default limit: the TTL is the remote server's to choose
	maxReply = 256              // addresses taken from one reply, the first ones
	// maxAddresses bounds the addresses of one device: those of a phone with its temporary ones, or of the devices behind a Wi-Fi
	// repeater that shows its own MAC address for all of them. One more is a device of its own.
	maxAddresses = 64
	maxTotal     = 65536 // pinholes of all devices; one reply opens a quarter of it at most
)

// Device is a client as the platform's neighbour table tells it: its MAC address, "" when none is known, the interface it is on, and its
// addresses, the one that asks first. Without a MAC address it is that one address. The same MAC address on another interface is another
// device: a host on one network can take the MAC address of a device on another.
//
// With Shared it stands for all clients of the link.PinholeShare with that ID instead, and has no address.
type Device struct {
	Shared         string
	MAC, Interface string
	Addresses      []netip.Addr
}

// identity is what tells one device with a MAC address from another.
type identity struct{ mac, iface string }

func (d Device) identity() identity { return identity{d.MAC, d.Interface} }

// Pinhole lets Client, or those who share by Shared, connect to Destination until Expires.
type Pinhole struct {
	Shared              string
	Client, Destination netip.Addr
	Expires             time.Time
}

type key struct {
	shared              string
	client, destination netip.Addr
}

// Table holds in memory which destinations each device has open. The pinholes are the pairs of them with the device's addresses of the
// same family, as no connection has both; what is shared is one pinhole for each destination. It is for one goroutine at a time.
type Table struct {
	macs map[identity]*device   // the devices with a MAC address
	of   map[netip.Addr]*device // the device of each address
	// what is shared, by Device.Shared
	shares map[string]*device
	all    queue
	most   crowd // every device, the one with the most pinholes first
	size   int   // the pinholes of all devices
}

// device is a Device that has a destination open.
type device struct {
	Device
	open  map[netip.Addr]*entry
	queue // what is in open
	// how many addresses and destinations it has, by family
	addresses, destinations [2]int
	size                    int // its pinholes
	at                      int // in Table.most
}

// New is an empty Table.
func New() *Table {
	return &Table{macs: map[identity]*device{}, of: map[netip.Addr]*device{}, shares: map[string]*device{}, all: queue{which: inAll}}
}

// Open opens the addresses of reply's answer to the client it goes to, whose device is not known: see openFor. It is for tests.
func (t *Table) Open(to netip.Addr, reply []byte, now time.Time) {
	t.openFor(Device{Addresses: []netip.Addr{to.Unmap().WithZone("")}}, addresses(reply), now)
}

// Pinholes are all that are open.
func (t *Table) Pinholes() iter.Seq[Pinhole] {
	return func(yield func(Pinhole) bool) {
		for _, d := range t.most {
			for _, p := range d.pinholes(d.entries...) {
				if !yield(Pinhole{p.shared, p.client, p.destination, d.open[p.destination].expires}) {
					return
				}
			}
		}
	}
}

// until is when the pinhole p expires; zero: it is not open.
func (t *Table) until(p key) time.Time {
	d := t.of[p.client]
	if p.shared != "" {
		d = t.shares[p.shared]
	} else if p.client.Is4() != p.destination.Is4() {
		return time.Time{}
	}
	if d != nil {
		if e := d.open[p.destination]; e != nil {
			return e.expires
		}
	}
	return time.Time{}
}

// openFor opens found, each destination with the time its record has left, to the device to; one that is open already keeps the longer of
// its two times. A destination of a family that the device has no address of waits for one.
//
// touched are the pinholes that are open for found, and all of the device when its addresses changed. closed are those that closed, of any
// device: they expired, lost their address, or made room at the limit, those closest to their expiry first of the device that
// has the most, but none that found asks for. One that was opened again is in both.
func (t *Table) openFor(to Device, found map[netip.Addr]time.Duration, now time.Time) (touched, closed []key) {
	closed = t.expire(now)
	d, changed, lost := t.place(to)
	closed = append(closed, lost...)
	until, need := map[netip.Addr]time.Time{}, 0
	for destination, ttl := range found {
		until[destination] = now.Add(min(ttl, maxTTL) + grace)
		if old := d.open[destination]; old != nil { // out of the table until there is room
			until[destination] = later(old.expires, until[destination])
			t.close(old)
		}
		need += d.weight(destination)
	}
	closed = append(closed, t.room(d, need)...)
	for destination, expires := range until {
		t.put(d, destination, expires)
	}
	entries := d.entries
	if !changed {
		entries = nil
		for destination := range found {
			if e := d.open[destination]; e != nil {
				entries = append(entries, e)
			}
		}
	}
	touched = d.pinholes(entries...)
	t.prune(d)
	return touched, closed
}

// adopt takes over p, which the firewall had open already, unless the table has it for longer.
func (t *Table) adopt(p Pinhole) {
	d := t.of[p.Client]
	if d == nil {
		d, _, _ = t.place(Device{Shared: p.Shared, Addresses: []netip.Addr{p.Client}})
	}
	t.put(d, p.Destination, p.Expires)
	t.room(d, 0)
	t.prune(d)
}

// place is the device of the address that asks, with the addresses that to tells: changed is whether it got one, and closed is what
// lost its address. An address that another device had leaves its pinholes there; one whose device was not known brings them along.
func (t *Table) place(to Device) (d *device, changed bool, closed []key) {
	if to.Shared != "" {
		if d = t.shares[to.Shared]; d == nil {
			d = t.device(Device{Shared: to.Shared})
		}
		return d, false, nil
	}
	asks := to.Addresses[0]
	d = t.of[asks]
	if d != nil && d.MAC == "" && to.MAC == "" {
		return d, false, nil
	}
	alone := func() *device {
		if d := t.of[asks]; d != nil {
			return d
		}
		d := t.device(Device{})
		t.join(d, asks)
		return d
	}
	if to.MAC == "" {
		if d != nil {
			closed = t.leave(d, asks)
			t.prune(d)
		}
		return alone(), true, closed
	}
	own := t.macs[to.identity()]
	if own == nil {
		own = t.device(Device{MAC: to.MAC, Interface: to.Interface})
	}
	for _, a := range slices.Clone(own.Addresses) {
		if !slices.Contains(to.Addresses, a) {
			closed = append(closed, t.leave(own, a)...)
		}
	}
	for _, a := range to.Addresses {
		from := t.of[a]
		if from == own {
			continue
		}
		if from != nil && from.MAC != "" {
			closed = append(closed, t.leave(from, a)...)
			t.prune(from)
			from = nil
		}
		if len(own.Addresses) == maxAddresses {
			continue
		}
		var had []*entry
		if from != nil {
			had = slices.Clone(from.entries)
			t.remove(from)
		}
		t.join(own, a)
		changed = true
		for _, e := range had {
			t.put(own, e.destination, e.expires)
		}
	}
	if t.of[asks] != own {
		return alone(), true, closed
	}
	return own, changed, closed
}

// put opens destination to d until expires, or for longer if it is; room for it is the caller's to make.
func (t *Table) put(d *device, destination netip.Addr, expires time.Time) {
	if d.weight(destination) == 0 {
		return
	}
	if old := d.open[destination]; old != nil {
		expires = later(old.expires, expires)
		t.close(old)
	}
	e := &entry{destination: destination, expires: expires, device: d}
	d.open[destination] = e
	heap.Push(&t.all, e)
	heap.Push(&d.queue, e)
	d.destinations[family(destination)]++
	t.count(d)
}

// room closes pinholes until d can have need more; they are those that closed.
func (t *Table) room(d *device, need int) (closed []key) {
	for t.size+need > maxTotal {
		from := t.most[0]
		closed = append(closed, from.pinholes(from.entries[0])...)
		t.close(from.entries[0])
		if from != d {
			t.prune(from)
		}
	}
	return closed
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// expire closes what has expired by now.
func (t *Table) expire(now time.Time) (closed []key) {
	for len(t.all.entries) > 0 && !t.all.entries[0].expires.After(now) {
		e := t.all.entries[0]
		closed = append(closed, e.device.pinholes(e)...)
		t.close(e)
		t.prune(e.device)
	}
	return closed
}

// close takes e out of the table.
func (t *Table) close(e *entry) {
	d := e.device
	delete(d.open, e.destination)
	heap.Remove(&t.all, e.at[inAll])
	heap.Remove(&d.queue, e.at[inDevice])
	d.destinations[family(e.destination)]--
	t.count(d)
}

// device is a new device in the table, without an address yet.
func (t *Table) device(is Device) *device {
	d := &device{Device: is, open: map[netip.Addr]*entry{}, queue: queue{which: inDevice}}
	if d.Shared != "" {
		t.shares[d.Shared] = d
	} else if d.MAC != "" {
		t.macs[d.identity()] = d
	}
	heap.Push(&t.most, d)
	return d
}

func (t *Table) join(d *device, a netip.Addr) {
	d.Addresses = append(d.Addresses, a)
	d.addresses[family(a)]++
	t.of[a] = d
	t.count(d)
}

// leave takes the address a from d; its pinholes are those that closed.
func (t *Table) leave(d *device, a netip.Addr) (closed []key) {
	for _, e := range d.entries {
		if a.Is4() == e.destination.Is4() {
			closed = append(closed, key{client: a, destination: e.destination})
		}
	}
	d.Addresses = slices.DeleteFunc(d.Addresses, func(b netip.Addr) bool { return a == b })
	d.addresses[family(a)]--
	delete(t.of, a)
	t.count(d)
	return closed
}

// prune removes d if it has nothing open, or nobody it is open to.
func (t *Table) prune(d *device) {
	if len(d.open) == 0 || len(d.Addresses) == 0 && d.Shared == "" {
		t.remove(d)
	}
}

// share opens to those who share by s what each of them has open.
func (t *Table) share(s link.PinholeShare) {
	var found []*entry
	for _, d := range t.most {
		if holdsAny(s.From, d.Addresses) {
			found = append(found, d.entries...)
		}
	}
	if len(found) == 0 {
		return
	}
	all, _, _ := t.place(Device{Shared: s.ID})
	for _, e := range found {
		t.put(all, e.destination, e.expires)
	}
	t.room(all, 0)
}

// holdsAny is whether one of networks holds one of addresses.
func holdsAny(networks []netip.Prefix, addresses []netip.Addr) bool {
	return slices.ContainsFunc(networks, func(n netip.Prefix) bool { return slices.ContainsFunc(addresses, n.Contains) })
}

// retain closes what is shared by none of shares.
func (t *Table) retain(shares []link.PinholeShare) {
	for id, d := range t.shares {
		if !slices.ContainsFunc(shares, func(s link.PinholeShare) bool { return s.ID == id }) {
			t.remove(d)
		}
	}
}

func (t *Table) remove(d *device) {
	for len(d.entries) > 0 {
		t.close(d.entries[0])
	}
	for _, a := range d.Addresses {
		delete(t.of, a)
	}
	delete(t.macs, d.identity())
	delete(t.shares, d.Shared)
	heap.Remove(&t.most, d.at)
}

// count sets the size of d after its addresses or destinations changed.
func (t *Table) count(d *device) {
	size := 0
	for f, n := range d.destinations {
		size += n * max(d.addresses[f], 1)
	}
	t.size += size - d.size
	d.size = size
	heap.Fix(&t.most, d.at)
}

// weight is how many pinholes destination counts as: one for each address of d of its family. Without such an address it counts as one,
// as d may get it, or is shared, but a device that is one address does not.
func (d *device) weight(destination netip.Addr) int {
	n := d.addresses[family(destination)]
	if n == 0 && (d.MAC != "" || d.Shared != "") {
		return 1
	}
	return n
}

// pinholes are those of entries.
func (d *device) pinholes(entries ...*entry) []key {
	all := make([]key, 0, len(entries)*max(len(d.Addresses), 1))
	if d.Shared != "" {
		for _, e := range entries {
			all = append(all, key{shared: d.Shared, destination: e.destination})
		}
	}
	for _, a := range d.Addresses {
		for _, e := range entries {
			if a.Is4() == e.destination.Is4() {
				all = append(all, key{client: a, destination: e.destination})
			}
		}
	}
	return all
}

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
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

// entry is a destination that is open to a device until it expires, and its place in the two queues that hold it.
type entry struct {
	destination netip.Addr
	expires     time.Time
	device      *device
	at          [2]int // by queue.which
}

const (
	inAll = iota
	inDevice
)

// queue is a heap of entries, the one closest to its expiry first.
type queue struct {
	which   int
	entries []*entry
}

func (q *queue) Len() int           { return len(q.entries) }
func (q *queue) Less(i, j int) bool { return q.entries[i].expires.Before(q.entries[j].expires) }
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

// crowd is a heap of devices, the one with the most pinholes first.
type crowd []*device

func (c crowd) Len() int           { return len(c) }
func (c crowd) Less(i, j int) bool { return c[i].size > c[j].size }
func (c crowd) Swap(i, j int) {
	c[i], c[j] = c[j], c[i]
	c[i].at, c[j].at = i, j
}
func (c *crowd) Push(x any) {
	d := x.(*device)
	d.at = len(*c)
	*c = append(*c, d)
}
func (c *crowd) Pop() any {
	last := len(*c) - 1
	d := (*c)[last]
	(*c)[last] = nil
	*c = (*c)[:last]
	return d
}
