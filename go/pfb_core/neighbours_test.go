package main

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

var (
	phoneAddr, otherAddr = netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")
	phoneMAC, otherMAC   = "02:00:00:00:00:01", "02:00:00:00:00:02"
)

// tableRig is a neighbour table a test sets, and how often it was read.
type tableRig struct {
	mu    sync.Mutex
	table map[netip.Addr]string
	guest map[netip.Addr]string // on another interface
	err   error
	reads atomic.Int32
	logs  atomic.Int32
	*neighbours
}

func newTableRig() *tableRig {
	r := &tableRig{table: map[netip.Addr]string{}}
	r.neighbours = newNeighbours(func(context.Context) (map[netip.Addr]link.Neighbour, error) {
		r.reads.Add(1)
		r.mu.Lock()
		defer r.mu.Unlock()
		all := on("igb1", r.table)
		maps.Copy(all, on("igb2", r.guest))
		return all, r.err
	}, func(string, ...any) { r.logs.Add(1) })
	return r
}

// on is table with each of its devices on the interface iface.
func on(iface string, table map[netip.Addr]string) map[netip.Addr]link.Neighbour {
	all := map[netip.Addr]link.Neighbour{}
	for a, mac := range table {
		all[a] = link.Neighbour{MAC: mac, Interface: iface}
	}
	return all
}

func (r *tableRig) set(table map[netip.Addr]string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.table, r.err = table, err
}

func (r *tableRig) want(t *testing.T, why string, a netip.Addr, mac string, reads int32) {
	t.Helper()
	if got := r.mac(t.Context(), a); got != mac || r.reads.Load() != reads {
		t.Errorf("%s: %s has %q after %d reads, want %q after %d", why, a, got, r.reads.Load(), mac, reads)
	}
}

// Scenario (#1621): a client's MAC address is known for its first query, and its next queries cost no read; an address that moves
// to another device, or that had no entry, is seen within neighboursFor.
func TestAClientsMACAddressIsKnownAtItsFirstQuery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC}, nil)
		r.want(t, "the first query", phoneAddr, phoneMAC, 1)
		r.want(t, "the next query", phoneAddr, phoneMAC, 1)
		r.want(t, "another zone and form", netip.MustParseAddr("::ffff:192.0.2.7"), phoneMAC, 1)
		time.Sleep(time.Millisecond) // the fake clock stands still: a query at the instant of a read shares it
		r.want(t, "an address without an entry", otherAddr, "", 2)
		r.want(t, "its next query", otherAddr, "", 2)
		third := netip.MustParseAddr("192.0.2.9")
		time.Sleep(time.Millisecond)
		r.want(t, "a third, without one too", third, "", 3)
		r.want(t, "the second again", otherAddr, "", 3)
		r.set(map[netip.Addr]string{phoneAddr: otherMAC, otherAddr: phoneMAC}, nil)
		time.Sleep(neighboursFor)
		r.want(t, "the address moved to another device", phoneAddr, otherMAC, 4)
		r.want(t, "the address has an entry now", otherAddr, phoneMAC, 4)
	})
}

// Scenario (#1621): the kernel drops the entry of a device that was silent for a while, and the device's next query does not bring it
// back before it is answered: the address is still that device's, until another one has it, or for neighboursKept.
func TestASilentDeviceKeepsItsMACAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC}, nil)
		r.want(t, "the first query", phoneAddr, phoneMAC, 1)
		r.set(nil, nil)
		time.Sleep(time.Hour)
		r.want(t, "silent for an hour", phoneAddr, phoneMAC, 2)
		r.want(t, "its next query", phoneAddr, phoneMAC, 2)
		r.set(map[netip.Addr]string{phoneAddr: otherMAC}, nil)
		time.Sleep(neighboursFor)
		r.want(t, "another device has the address", phoneAddr, otherMAC, 3)
		r.set(nil, nil)
		time.Sleep(neighboursKept)
		r.want(t, "silent for too long", phoneAddr, "", 4)
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC}, nil)
		time.Sleep(neighboursFor)
		r.want(t, "back", phoneAddr, phoneMAC, 5)
		r.set(nil, errors.New("down"))
		time.Sleep(neighboursKept)
		r.want(t, "silent for too long while the table cannot be read", phoneAddr, "", 6)
	})
}

// Scenario (#1621): an address that two devices hold now is no longer its last device's, until one of them alone has it.
func TestAnAddressThatTwoDevicesHoldLosesItsLastOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC}, nil)
		r.want(t, "one device", phoneAddr, phoneMAC, 1)
		r.set(map[netip.Addr]string{phoneAddr: ""}, nil)
		time.Sleep(neighboursFor)
		r.want(t, "two devices", phoneAddr, "", 2)
		r.want(t, "the next query", phoneAddr, "", 2)
		r.set(map[netip.Addr]string{phoneAddr: otherMAC}, nil)
		time.Sleep(neighboursFor)
		r.want(t, "the other device alone", phoneAddr, otherMAC, 3)
	})
}

// Scenario (#5744): a client's device has all its addresses, the client's own first and then those seen last; an address that it had a
// while ago is still one, and a client without a MAC address is a device of its own.
func TestADevicesAddresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		v6, old := netip.MustParseAddr("2001:db8::8"), netip.MustParseAddr("2001:db8::7") // by address, old comes first
		want := func(why string, a netip.Addr, mac string, addresses ...netip.Addr) {
			t.Helper()
			if got := r.look(t.Context(), a)(); got.MAC != mac || !slices.Equal(got.Addresses, addresses) {
				t.Errorf("%s: %s is %v, want %s with %v", why, a, got, mac, addresses)
			}
		}
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC, old: phoneMAC, otherAddr: otherMAC}, nil)
		want("two addresses", old, phoneMAC, old, phoneAddr)
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC, v6: phoneMAC}, nil)
		time.Sleep(time.Hour)
		want("one is silent", phoneAddr.WithZone(""), phoneMAC, phoneAddr, v6, old)
		time.Sleep(neighboursKept - time.Hour)
		want("silent for too long", v6, phoneMAC, v6, phoneAddr)
		r.set(map[netip.Addr]string{phoneAddr: "", otherAddr: ""}, nil)
		time.Sleep(neighboursFor)
		want("two devices hold it", phoneAddr, "", phoneAddr)
		want("no entry", netip.MustParseAddr("192.0.2.99"), "", netip.MustParseAddr("192.0.2.99"))
	})
}

// Scenario (#5744): a host on another interface that takes a device's MAC address gets none of its addresses, nor it of the host's.
func TestTheSameMACAddressOnAnotherInterfaceSharesNoAddress(t *testing.T) {
	r := newTableRig()
	r.table, r.guest = map[netip.Addr]string{phoneAddr: phoneMAC}, map[netip.Addr]string{otherAddr: phoneMAC}
	for a, iface := range map[netip.Addr]string{phoneAddr.WithZone(""): "igb1", otherAddr: "igb2"} {
		if got := r.look(t.Context(), a)(); got.MAC != phoneMAC || got.Interface != iface || !slices.Equal(got.Addresses, []netip.Addr{a}) {
			t.Errorf("%s is %+v; want it alone, on %s", a, got, iface)
		}
	}
}

// Scenario (#5744): whatever changes who holds which address is told, an address that is forgotten too; a read that finds the same is not.
func TestAChangeOfTheNeighboursIsTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		told := 0
		r.changed = func() { told++ }
		look := func(why string, want int) {
			t.Helper()
			told = 0
			time.Sleep(neighboursFor)
			r.mac(t.Context(), otherAddr)
			if told != want {
				t.Errorf("%s: told %d times; want %d", why, told, want)
			}
		}
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC, otherAddr: otherMAC}, nil)
		look("new addresses", 1)
		look("the same", 0)
		r.set(map[netip.Addr]string{phoneAddr: otherMAC, otherAddr: otherMAC}, nil)
		look("another device", 1)
		r.set(map[netip.Addr]string{otherAddr: otherMAC}, nil)
		look("one is silent", 0)
		time.Sleep(neighboursKept)
		look("and forgotten", 1)

		// a look on its own reads the table too, unless that was just done
		reads := r.reads.Load()
		r.fresh(t.Context())
		if got := r.reads.Load(); got != reads {
			t.Errorf("a look right after a read read the table again")
		}
		time.Sleep(neighboursFor)
		told = 0
		r.set(map[netip.Addr]string{otherAddr: phoneMAC}, nil)
		if r.fresh(t.Context()); told != 1 || r.macs()[otherAddr] != phoneMAC {
			t.Errorf("a look on its own told %d times of %v", told, r.macs())
		}
	})
}

// Scenario (#5744): a host that changes its address all the time does not fill Core's memory. What the firewall has now stays known.
func TestTheNeighboursKeptAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		for i := range 20 {
			table := map[netip.Addr]string{phoneAddr: phoneMAC}
			for j := range 1000 {
				table[netip.AddrFrom4([4]byte{10, byte(i), byte(j >> 8), byte(j)})] = otherMAC
			}
			r.set(table, nil)
			time.Sleep(neighboursFor)
			r.mac(t.Context(), phoneAddr)
			if n := len(r.neighbours.table); n > 16384 || r.neighbours.table[phoneAddr].MAC != phoneMAC || i == 5 && n != 6001 {
				t.Fatalf("after %d reads, %d addresses are kept", i+1, n)
			}
		}
		table := map[netip.Addr]string{phoneAddr: phoneMAC}
		for i := range 17000 {
			table[netip.AddrFrom4([4]byte{10, 99, byte(i >> 8), byte(i)})] = otherMAC
		}
		r.set(table, nil)
		time.Sleep(neighboursFor)
		r.mac(t.Context(), phoneAddr)
		r.set(nil, errors.New("no answer"))
		time.Sleep(neighboursFor)
		if got := r.mac(t.Context(), phoneAddr); got != phoneMAC || len(r.neighbours.table) != 17001 {
			t.Errorf("after a failed read, the phone has %q and %d addresses are kept, want all", got, len(r.neighbours.table))
		}
	})
}

// Scenario (#1621): the queries that wait for a table share one read made after they came.
func TestQueriesAtOnceShareARead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		read := r.read
		r.read = func(ctx context.Context) (map[netip.Addr]link.Neighbour, error) {
			time.Sleep(time.Millisecond)
			return read(ctx)
		}
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC}, nil)
		var wg sync.WaitGroup
		for i := range 50 {
			a := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
			if i%2 == 0 {
				a = phoneAddr
			}
			wg.Go(func() {
				if got := r.mac(t.Context(), a); (got == phoneMAC) != (a == phoneAddr) {
					t.Errorf("%s has %q", a, got)
				}
			})
		}
		wg.Wait()
		if n := r.reads.Load(); n > 2 {
			t.Errorf("50 queries at once made %d reads, want one, and one for those that came while it ran", n)
		}
	})
}

// Scenario (#1621): an Outpost that does not answer holds a query back neighboursWait at most, and the next ones not at all until
// neighboursFor has passed; the addresses last read stay, and one outage is one log line.
func TestATableThatCannotBeReadHoldsNoQueryBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC}, nil)
		r.want(t, "a good read", phoneAddr, phoneMAC, 1)
		read := r.read
		r.read = func(ctx context.Context) (map[netip.Addr]link.Neighbour, error) {
			r.reads.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		time.Sleep(time.Millisecond)
		start := time.Now()
		r.want(t, "a read that hangs", otherAddr, "", 2)
		if d := time.Since(start); d != neighboursWait {
			t.Errorf("the query was held back %v, want %v", d, neighboursWait)
		}
		r.want(t, "the next query, of another address", netip.MustParseAddr("192.0.2.9"), "", 2)
		r.want(t, "the address read before", phoneAddr, phoneMAC, 2)
		if d := time.Since(start); d != neighboursWait {
			t.Errorf("the next queries were held back too: %v in all", d)
		}
		time.Sleep(neighboursFor)
		r.want(t, "tried again", phoneAddr, phoneMAC, 3)
		if n := r.logs.Load(); n != 1 {
			t.Errorf("one outage made %d log lines, want 1", n)
		}
		r.read = read
		r.set(nil, nil)
		time.Sleep(neighboursFor)
		r.want(t, "a table again, without the address: it stays the device's", phoneAddr, phoneMAC, 4)
		r.set(nil, errors.New("down"))
		time.Sleep(neighboursFor)
		r.want(t, "a second outage", phoneAddr, phoneMAC, 5)
		if n := r.logs.Load(); n != 2 {
			t.Errorf("a second outage: %d log lines in all, want 2", n)
		}
	})
}

// Scenario (#1621): a query given up while the table is read says nothing of the table: the next one reads it.
func TestAQueryGivenUpIsNoFailedRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		r.set(map[netip.Addr]string{otherAddr: otherMAC}, nil)
		read := r.read
		ctx, cancel := context.WithCancel(t.Context())
		r.read = func(readCtx context.Context) (map[netip.Addr]link.Neighbour, error) {
			r.reads.Add(1)
			cancel()
			<-readCtx.Done()
			return nil, readCtx.Err()
		}
		if got := r.mac(ctx, phoneAddr); got != "" {
			t.Errorf("the query given up has %q", got)
		}
		r.read = read
		time.Sleep(time.Millisecond)
		r.want(t, "the next query", otherAddr, otherMAC, 2)
		if n := r.logs.Load(); n != 0 {
			t.Errorf("%d log lines, want none", n)
		}
	})
}

// Scenario (#4299): a trace looks for a device before it is on the network, or while the table cannot be read. The device's own first query
// finds its MAC address all the same.
func TestALookOnACopyLeavesNoMark(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newTableRig()
		if mac := r.copied().mac(t.Context(), phoneAddr); mac != "" {
			t.Errorf("a device that is not there has %q", mac)
		}
		r.set(nil, errors.New("busy"))
		r.copied().mac(t.Context(), phoneAddr)
		time.Sleep(time.Second)
		r.set(map[netip.Addr]string{phoneAddr: phoneMAC}, nil)
		if mac := r.copied().mac(t.Context(), phoneAddr); mac != phoneMAC || len(r.neighbours.table) != 0 {
			t.Errorf("a copy finds %q, and the table served then holds %v", mac, r.neighbours.table)
		}
		r.want(t, "its first query", phoneAddr, phoneMAC, 4)
		r.set(nil, errors.New("busy"))
		if mac := r.copied().mac(t.Context(), phoneAddr); mac != phoneMAC || r.logs.Load() != 0 {
			t.Errorf("a copy knows %q of a device the table held, and logged %d lines", mac, r.logs.Load())
		}
	})
}
