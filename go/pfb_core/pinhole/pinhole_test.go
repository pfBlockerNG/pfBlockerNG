package pinhole

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

var (
	t0      = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	clientA = netip.MustParseAddr("10.0.2.3")
	clientB = netip.MustParseAddr("10.0.2.4")
	dest1   = netip.MustParseAddr("192.0.2.1")
	dest2   = netip.MustParseAddr("192.0.2.2")
)

func header(name string, ttl uint32) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: ttl}
}

// address is an A or AAAA record holding addr.
func address(addr netip.Addr, ttl uint32) dnsmessage.Resource {
	rr := dnsmessage.Resource{Header: header("www.example.", ttl)}
	if addr.Is4() {
		rr.Body = &dnsmessage.AResource{A: addr.As4()}
	} else {
		rr.Body = &dnsmessage.AAAAResource{AAAA: addr.As16()}
	}
	return rr
}

func replyOf(t testing.TB, m dnsmessage.Message) []byte {
	t.Helper()
	m.Response = true
	m.Questions = []dnsmessage.Question{{Name: dnsmessage.MustNewName("www.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func answers(t testing.TB, rrs ...dnsmessage.Resource) []byte {
	t.Helper()
	return replyOf(t, dnsmessage.Message{Answers: rrs})
}

// told is pinholes as text, in a fixed order.
func told(ps []Pinhole) []string {
	out := []string{}
	for _, p := range ps {
		who := p.Shared
		if p.Client.IsValid() {
			who += p.Client.String()
		}
		out = append(out, fmt.Sprintf("%s>%s until %s", who, p.Destination, p.Expires.Sub(t0)))
	}
	slices.Sort(out)
	return out
}

func want(t *testing.T, what string, got []Pinhole, wanted ...string) {
	t.Helper()
	slices.Sort(wanted)
	if g := told(got); !slices.Equal(g, wanted) {
		t.Fatalf("%s: got %q, want %q", what, g, wanted)
	}
}

func held(table *Table) map[key]time.Time {
	all := map[key]time.Time{}
	for p := range table.Pinholes() {
		all[key{p.Shared, p.Client, p.Destination}] = p.Expires
	}
	return all
}

// change is what openFor opened and closed in table. Each of these, and each pinhole with another time, is one that openFor told of.
func change(t testing.TB, table *Table, to Device, found map[netip.Addr]time.Duration, now time.Time) (opened, closed []Pinhole) {
	t.Helper()
	before := held(table)
	touched, gone := table.openFor(to, found, now)
	after, told := held(table), map[key]bool{}
	for _, p := range touched {
		if told[p] = true; after[p].IsZero() {
			t.Fatalf("%v is told of as open and is not", p)
		}
	}
	for _, p := range gone {
		told[p] = true
	}
	for p, expires := range after {
		if before[p].IsZero() {
			opened = append(opened, Pinhole{p.shared, p.client, p.destination, expires})
		}
		if !before[p].Equal(expires) && !told[p] {
			t.Fatalf("%v is open until %v, which was not told", p, expires)
		}
	}
	for p, expires := range before {
		if after[p].IsZero() {
			if closed = append(closed, Pinhole{p.shared, p.client, p.destination, expires}); !told[p] {
				t.Fatalf("%v closed, which was not told", p)
			}
		}
	}
	return opened, closed
}

// lookup is change by a reply to a client whose device is not known.
func lookup(t testing.TB, table *Table, client netip.Addr, reply []byte, now time.Time) (opened, closed []Pinhole) {
	t.Helper()
	return change(t, table, Device{Addresses: []netip.Addr{client.Unmap().WithZone("")}}, addresses(reply), now)
}

// A reply opens exactly the addresses in its answer, each for the TTL of its own record and 10 minutes more.
func TestAReplyOpensTheAddressesOfItsAnswer(t *testing.T) {
	alias := dnsmessage.Resource{Header: header("www.example.", 5), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.")}}
	https := dnsmessage.Resource{Header: header("www.example.", 120), Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
		Priority: 1, Target: dnsmessage.MustNewName("."), Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamALPN, Value: []byte("\x02h2")},
			{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 1, 192, 0, 2, 2}},
			{Key: dnsmessage.SVCParamIPv6Hint, Value: netip.MustParseAddr("2001:db8::1").AsSlice()},
		}}}}
	svcb := dnsmessage.Resource{Header: header("www.example.", 60), Body: &dnsmessage.SVCBResource{
		Priority: 1, Target: dnsmessage.MustNewName("."), Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 9}}}}}
	noHints := dnsmessage.Resource{Header: header("www.example.", 60), Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
		Priority: 1, Target: dnsmessage.MustNewName(".")}}}
	aliasMode := dnsmessage.Resource{Header: header("www.example.", 60), Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
		Priority: 0, Target: dnsmessage.MustNewName("cdn.example."), Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 1}}}}}}
	otherClass := address(dest1, 60)
	otherClass.Header.Class = dnsmessage.ClassCHAOS
	malformed := dnsmessage.Resource{Header: header("www.example.", 60), Body: &dnsmessage.UnknownResource{Type: dnsmessage.TypeA, Data: []byte{192, 0, 2}}}
	tooLong := dnsmessage.Resource{Header: header("www.example.", 60), Body: &dnsmessage.UnknownResource{Type: dnsmessage.TypeA, Data: []byte{192, 0, 2, 1, 192, 0, 2, 9}}}
	badHint := dnsmessage.Resource{Header: header("www.example.", 60), Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
		Priority: 1, Target: dnsmessage.MustNewName("."), Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 1, 192}}}}}}
	good := answers(t, address(dest1, 60), address(dest2, 60))

	for name, c := range map[string]struct {
		reply []byte
		want  []string
	}{
		"A and AAAA, each with its TTL": {answers(t, address(dest1, 60), address(netip.MustParseAddr("2001:db8::1"), 300)),
			[]string{"10.0.2.3>192.0.2.1 until 11m0s", "2001:db8:1::7>2001:db8::1 until 15m0s"}},
		"behind a CNAME": {answers(t, alias, address(dest1, 60)), []string{"10.0.2.3>192.0.2.1 until 11m0s"}},
		"HTTPS hints":    {answers(t, https), []string{"10.0.2.3>192.0.2.1 until 12m0s", "10.0.2.3>192.0.2.2 until 12m0s", "2001:db8:1::7>2001:db8::1 until 12m0s"}},
		"SVCB hints":     {answers(t, svcb), []string{"10.0.2.3>192.0.2.9 until 11m0s"}},
		"no hints":       {answers(t, noHints), nil},
		"one address twice keeps the longer TTL": {answers(t, address(dest1, 60), address(dest1, 300), address(dest1, 30)),
			[]string{"10.0.2.3>192.0.2.1 until 15m0s"}},
		"TTL 0":            {answers(t, address(dest1, 0)), []string{"10.0.2.3>192.0.2.1 until 10m0s"}},
		"IPv4-mapped AAAA": {answers(t, address(netip.MustParseAddr("::ffff:192.0.2.1"), 60)), []string{"10.0.2.3>192.0.2.1 until 11m0s"}},
		"a blocked name's 0.0.0.0 and ::": {answers(t, address(netip.IPv4Unspecified(), 60), address(netip.IPv6Unspecified(), 60),
			address(netip.MustParseAddr("::ffff:0.0.0.0"), 60)), nil},
		"NODATA":        {answers(t), nil},
		"another class": {answers(t, otherClass, address(dest2, 60)), []string{"10.0.2.3>192.0.2.2 until 11m0s"}},
		"outside the answer": {replyOf(t, dnsmessage.Message{Authorities: []dnsmessage.Resource{address(dest1, 60)},
			Additionals: []dnsmessage.Resource{address(dest2, 60)}}), nil},
		"a malformed record is skipped":               {answers(t, malformed, address(dest2, 60)), []string{"10.0.2.3>192.0.2.2 until 11m0s"}},
		"a record that is too long is skipped":        {answers(t, tooLong, address(dest2, 60)), []string{"10.0.2.3>192.0.2.2 until 11m0s"}},
		"a hint cut short is skipped":                 {answers(t, badHint, address(dest2, 60)), []string{"10.0.2.3>192.0.2.2 until 11m0s"}},
		"a TTL over a day counts as a day":            {answers(t, address(dest1, 0xffffffff)), []string{"10.0.2.3>192.0.2.1 until 24h10m0s"}},
		"the hints of an alias, which clients ignore": {answers(t, aliasMode, address(dest2, 60)), []string{"10.0.2.3>192.0.2.2 until 11m0s"}},
		"an error that echoes the client's records": {replyOf(t, dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeFormatError},
			Answers: []dnsmessage.Resource{address(dest1, 60)}}), nil},
		"another opcode that echoes the client's records": {replyOf(t, dnsmessage.Message{Header: dnsmessage.Header{OpCode: 5},
			Answers: []dnsmessage.Resource{address(dest1, 60)}}), nil},
		"cut short":     {good[:len(good)-1], []string{"10.0.2.3>192.0.2.1 until 11m0s"}},
		"not a message": {[]byte("no"), nil},
		"no reply":      {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			opened, closed := change(t, New(), Device{MAC: phone, Addresses: []netip.Addr{clientA, phoneV6}}, addresses(c.reply), t0)
			want(t, "opened", opened, c.want...)
			want(t, "closed", closed)
		})
	}
}

// A pinhole is one client's: another client that did not ask has none, and gets its own when it asks.
func TestPinholesArePerClient(t *testing.T) {
	table, reply := New(), answers(t, address(dest1, 60))
	opened, _ := lookup(t, table, clientA, reply, t0)
	want(t, "the first client", opened, "10.0.2.3>192.0.2.1 until 11m0s")
	opened, _ = lookup(t, table, clientB, reply, t0.Add(time.Minute))
	want(t, "the second client", opened, "10.0.2.4>192.0.2.1 until 12m0s")
	_, closed := lookup(t, table, clientB, nil, t0.Add(11*time.Minute))
	want(t, "closed when the first one expires", closed, "10.0.2.3>192.0.2.1 until 11m0s")
}

// The same address answered again is not a new pinhole: it lasts longer, and a shorter TTL never shortens it.
func TestAnotherReplyExtendsAndNeverShortens(t *testing.T) {
	table := New()
	lookup(t, table, clientA, answers(t, address(dest1, 300)), t0)                                  // until 15m
	opened, closed := lookup(t, table, clientA, answers(t, address(dest1, 0)), t0.Add(time.Minute)) // would be 11m
	want(t, "opened by a shorter TTL", opened)
	want(t, "closed by a shorter TTL", closed)
	_, closed = lookup(t, table, clientA, nil, t0.Add(15*time.Minute-1))
	want(t, "closed before the longer expiry", closed)
	opened, _ = lookup(t, table, clientA, answers(t, address(dest1, 60)), t0.Add(15*time.Minute-1))
	want(t, "opened while it lasts", opened)
	_, closed = lookup(t, table, clientA, nil, t0.Add(26*time.Minute-2))
	want(t, "closed before the extended expiry", closed)
	_, closed = lookup(t, table, clientA, nil, t0.Add(26*time.Minute-1))
	want(t, "closed at the extended expiry", closed, "10.0.2.3>192.0.2.1 until 25m59.999999999s")
}

// A reply that renews a pinhole which has just expired keeps it.
func TestAReplyRenewsAnExpiredPinhole(t *testing.T) {
	table, reply := New(), answers(t, address(dest1, 60))
	lookup(t, table, clientA, reply, t0)
	opened, closed := lookup(t, table, clientA, reply, t0.Add(11*time.Minute))
	want(t, "opened", opened)
	want(t, "closed", closed)
	_, closed = lookup(t, table, clientA, nil, t0.Add(22*time.Minute))
	want(t, "closed at the new expiry", closed, "10.0.2.3>192.0.2.1 until 22m0s")
}

// numbered is the i-th address of 100.64.0.0/10.
func numbered(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{100, 64 + byte(i>>16), byte(i >> 8), byte(i)})
}

// fill opens n pinholes for client, for the addresses from first on; the TTLs grow by a second from ttl.
func fill(t *testing.T, table *Table, client netip.Addr, first, n int, ttl uint32) {
	t.Helper()
	before := table.size
	for i := range n {
		table.openFor(Device{Addresses: []netip.Addr{client}}, map[netip.Addr]time.Duration{numbered(first + i): time.Duration(ttl+uint32(i)) * time.Second}, t0)
	}
	if table.size != before+n {
		t.Fatalf("%d pinholes are open, want %d more than %d", table.size, n, before)
	}
}

// At the limit, the pinhole closest to its expiry of the device that has the most makes room. Another device's, closer still, stays.
func TestTheLimitClosesThePinholeClosestToExpiry(t *testing.T) {
	table := New()
	lookup(t, table, clientB, answers(t, address(dest2, 1)), t0)
	fill(t, table, clientA, 1, maxTotal-1, 1000)
	// The first one is extended, so the second is now the closest.
	lookup(t, table, clientA, answers(t, address(numbered(1), 90000)), t0)
	opened, closed := lookup(t, table, clientA, answers(t, address(dest1, 60)), t0)
	want(t, "opened", opened, "10.0.2.3>192.0.2.1 until 11m0s")
	want(t, "closed", closed, "10.0.2.3>100.64.0.2 until 26m41s")
}

// At the limit, the addresses of one reply make no room for each other, nor does one that was open already.
func TestAtTheLimitEveryAddressOfTheReplyIsOpen(t *testing.T) {
	table := New()
	lookup(t, table, clientA, answers(t, address(dest1, 1)), t0)
	fill(t, table, clientA, 1, maxTotal-1, 1000)
	three := answers(t, address(numbered(100000), 60), address(numbered(100001), 60), address(dest1, 60))
	opened, closed := lookup(t, table, clientA, three, t0)
	want(t, "opened", opened, "10.0.2.3>100.65.134.160 until 11m0s", "10.0.2.3>100.65.134.161 until 11m0s")
	want(t, "closed", closed, "10.0.2.3>100.64.0.1 until 26m40s", "10.0.2.3>100.64.0.2 until 26m41s")
	opened, _ = lookup(t, table, clientA, three, t0)
	want(t, "opened by the same reply again", opened)
}

// At the limit for all, the device that holds the most makes room, with the pinhole of its own that is closest to its expiry: one that
// holds few keeps them, however soon they expire.
func TestAtTheTotalLimitTheDeviceWithTheMostMakesRoom(t *testing.T) {
	table := New()
	lookup(t, table, clientB, answers(t, address(dest2, 1)), t0)
	client := netip.MustParseAddr("10.0.3.0")
	for range 3 {
		client = client.Next()
		fill(t, table, client, 1, maxTotal/4, 2000)
	}
	client = client.Next()
	fill(t, table, client, 1, maxTotal/4-1, 1000)
	opened, closed := lookup(t, table, clientA, answers(t, address(dest1, 60)), t0)
	want(t, "opened", opened, "10.0.2.3>192.0.2.1 until 11m0s")
	if len(closed) != 1 || closed[0].Destination != numbered(1) || closed[0].Client == client {
		t.Fatalf("closed %q, want the closest to its expiry of a device with %d", told(closed), maxTotal/4)
	}
	// The next ones come from the others that hold as many, and then from all four in turn.
	closers := map[netip.Addr]int{}
	var forty []dnsmessage.Resource
	for i := range 40 {
		forty = append(forty, address(numbered(200000+i), 60))
	}
	if _, closed = lookup(t, table, clientA, answers(t, forty...), t0); len(closed) != 40 {
		t.Fatalf("closed %d, want 40", len(closed))
	}
	for _, p := range closed {
		closers[p.Client]++
	}
	if len(closers) != 4 || closers[clientB]+closers[clientA] != 0 {
		t.Fatalf("made room: %v, want the four that hold the most", closers)
	}
	// An expired pinhole makes room by itself.
	opened, closed = lookup(t, table, clientB, nil, t0.Add(10*time.Minute+time.Second))
	want(t, "opened after an expiry", opened)
	want(t, "closed after an expiry", closed, "10.0.2.4>192.0.2.2 until 10m1s")
}

const (
	phone, laptop = "02:00:00:00:00:01", "02:00:00:00:00:02"
)

var (
	phoneV6  = netip.MustParseAddr("2001:db8:1::7")
	phoneTmp = netip.MustParseAddr("2001:db8:1::8")
	dest6    = netip.MustParseAddr("2001:db8:2::1")
)

// A lookup by one address of a device opens the pinhole for all its addresses of the destination's family, and one that the device gets
// later has those that are open.
func TestAPinholeIsForEveryAddressOfItsDevice(t *testing.T) {
	table := New()
	device := Device{MAC: phone, Addresses: []netip.Addr{clientA, phoneV6}}
	opened, _ := change(t, table, device, addresses(answers(t, address(dest1, 60), address(dest6, 300))), t0)
	want(t, "opened", opened, "10.0.2.3>192.0.2.1 until 11m0s", "2001:db8:1::7>2001:db8:2::1 until 15m0s")
	device.Addresses = append(device.Addresses, phoneTmp)
	opened, closed := change(t, table, device, nil, t0.Add(time.Minute))
	want(t, "opened for the new address", opened, "2001:db8:1::8>2001:db8:2::1 until 15m0s")
	want(t, "closed by the new address", closed)
	opened, _ = change(t, table, device, nil, t0.Add(time.Minute))
	want(t, "opened by the same device again", opened)
	// An address it no longer has loses them.
	device.Addresses = []netip.Addr{clientA, phoneTmp}
	_, closed = change(t, table, device, nil, t0.Add(time.Minute))
	want(t, "closed for the address that is gone", closed, "2001:db8:1::7>2001:db8:2::1 until 15m0s")
}

// An address that moves to another device leaves its pinholes behind; one whose device was not known brings them along.
func TestAnAddressChangesItsDevice(t *testing.T) {
	table := New()
	lookup(t, table, clientA, answers(t, address(dest1, 60)), t0) // no MAC address is known
	opened, closed := change(t, table, Device{MAC: phone, Addresses: []netip.Addr{clientA, clientB}}, nil, t0)
	want(t, "opened once the device is known", opened, "10.0.2.4>192.0.2.1 until 11m0s")
	want(t, "closed once the device is known", closed)
	opened, closed = change(t, table, Device{MAC: laptop, Addresses: []netip.Addr{clientA}}, addresses(answers(t, address(dest2, 60))), t0)
	want(t, "opened for the next device", opened, "10.0.2.3>192.0.2.2 until 11m0s")
	want(t, "closed for the next device", closed, "10.0.2.3>192.0.2.1 until 11m0s")
	_, closed = lookup(t, table, clientA, nil, t0)
	want(t, "closed when two devices hold the address", closed, "10.0.2.3>192.0.2.2 until 11m0s")
	_, closed = lookup(t, table, clientB, nil, t0.Add(11*time.Minute))
	want(t, "the first device kept its own", closed, "10.0.2.4>192.0.2.1 until 11m0s")
}

// One reply opens 256 addresses at most, the first ones: it can neither hold the lock for long nor close all else of a client.
func TestOneReplyOpensALimitedNumberOfAddresses(t *testing.T) {
	var records []dnsmessage.Resource
	var hints []byte
	for i := range 300 {
		a := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		records = append(records, address(a, 60))
		hints = append(hints, a.AsSlice()...)
	}
	https := dnsmessage.Resource{Header: header("www.example.", 60), Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
		Priority: 1, Target: dnsmessage.MustNewName("."), Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamIPv4Hint, Value: hints}}}}}
	for name, reply := range map[string][]byte{"records": answers(t, records...), "hints": answers(t, https)} {
		t.Run(name, func(t *testing.T) {
			opened, _ := lookup(t, New(), clientA, reply, t0)
			last := netip.MustParseAddr("198.18.0.255")
			if len(opened) != 256 || slices.ContainsFunc(opened, func(p Pinhole) bool { return last.Less(p.Destination) }) {
				t.Fatalf("opened %d, want the first 256", len(opened))
			}
		})
	}
}

// A client that had many pinholes and has one left holds the memory of one: the limits bound the memory too.
func TestAClientsMemoryFollowsItsPinholes(t *testing.T) {
	table := New()
	fill(t, table, clientA, 1, 4095, 0)
	lookup(t, table, clientA, answers(t, address(dest1, 80000)), t0)
	_, closed := lookup(t, table, clientA, nil, t0.Add(12*time.Hour))
	if len(closed) != 4095 {
		t.Fatalf("closed %d, want 4095", len(closed))
	}
	if held := cap(table.of[clientA].entries); held > 16 {
		t.Fatalf("a client with 1 pinhole holds memory for %d", held)
	}
}

// Under random replies, what the table tells matches a plain map of pinholes, and a client without one is forgotten.
func TestRandomRepliesMatchAPlainMap(t *testing.T) {
	type pair struct{ client, destination netip.Addr }
	rng := rand.New(rand.NewPCG(1, 2))
	table, model, now := New(), map[pair]time.Time{}, t0
	for step := range 3000 {
		now = now.Add(time.Duration(rng.IntN(300)) * time.Second)
		client := netip.AddrFrom4([4]byte{10, 0, 4, byte(rng.IntN(6))})
		var rrs []dnsmessage.Resource
		var wantOpened, wantClosed []Pinhole
		for i := range rng.IntN(4) {
			p := pair{client, numbered(10*i + rng.IntN(10))}
			ttl := uint32(rng.IntN(3000))
			rrs = append(rrs, address(p.destination, ttl))
			expires := now.Add(time.Duration(ttl)*time.Second + 10*time.Minute)
			old, open := model[p]
			if !open {
				wantOpened = append(wantOpened, Pinhole{Client: client, Destination: p.destination, Expires: expires})
			}
			if !open || expires.After(old) {
				model[p] = expires
			}
		}
		clients := map[netip.Addr]bool{}
		for p, expires := range model {
			if expires.After(now) {
				clients[p.client] = true
				continue
			}
			wantClosed = append(wantClosed, Pinhole{Client: p.client, Destination: p.destination, Expires: expires})
			delete(model, p)
		}
		opened, closed := lookup(t, table, client, answers(t, rrs...), now)
		want(t, fmt.Sprintf("step %d: opened", step), opened, told(wantOpened)...)
		want(t, fmt.Sprintf("step %d: closed", step), closed, told(wantClosed)...)
		if checkTable(t, table); len(table.of) != len(clients) || table.size != len(model) {
			t.Fatalf("step %d: the table holds %d clients and %d pinholes, want %d and %d", step, len(table.of), table.size, len(clients), len(model))
		}
	}
}

// checkTable has table's parts agree with each other: every device has an address and something open, is found by each, and is counted
// for what it has.
func checkTable(t *testing.T, table *Table) {
	t.Helper()
	total, entries, addresses, macs, shares := 0, 0, 0, 0, 0
	for i, d := range table.most {
		if d.at != i || i > 0 && d.size > table.most[(i-1)/2].size || (len(d.Addresses) == 0) != (d.Shared != "") || len(d.open) == 0 || len(d.entries) != len(d.open) {
			t.Fatalf("%v is out of place with %d open", d.Device, len(d.open))
		}
		if d.Shared != "" {
			if shares++; table.shares[d.Shared] != d || d.MAC != "" {
				t.Fatalf("%v is not found by what it shares by", d.Device)
			}
		} else if d.MAC != "" {
			if macs++; table.macs[d.identity()] != d {
				t.Fatalf("%v is not found by its MAC address", d.Device)
			}
		} else if len(d.Addresses) != 1 {
			t.Fatalf("%v has no MAC address and is not one address", d.Device)
		}
		size := 0
		for destination, e := range d.open {
			if e.destination != destination || e.device != d || d.entries[e.at[inDevice]] != e || table.all.entries[e.at[inAll]] != e {
				t.Fatalf("%v: %v is out of place", d.Device, destination)
			}
			for _, a := range d.Addresses {
				if a.Is4() == destination.Is4() {
					size++
				}
			}
			if d.Shared != "" || len(d.pinholes(e)) == 0 {
				size++
			}
		}
		for _, a := range d.Addresses {
			if table.of[a] != d {
				t.Fatalf("%v is not found by %v", d.Device, a)
			}
		}
		if d.size != size || len(d.Addresses) > maxAddresses {
			t.Fatalf("%v counts as %d, want %d", d.Device, d.size, size)
		}
		total, entries, addresses = total+size, entries+len(d.open), addresses+len(d.Addresses)
	}
	if table.size != total || total > maxTotal || len(table.all.entries) != entries || len(table.of) != addresses || len(table.macs) != macs || len(table.shares) != shares {
		t.Fatalf("the table counts %d pinholes, %d entries, %d addresses and %d MAC addresses, want %d, %d, %d and %d", table.size,
			len(table.all.entries), len(table.of), len(table.macs), total, entries, addresses, macs)
	}
}

// Devices get, lose and trade addresses at random: the table's parts agree with each other, and what it tells
// is what changed.
func TestRandomDevices(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	table, now := New(), t0
	macs := []string{"", "", phone, laptop}
	for range 5000 {
		now = now.Add(time.Duration(rng.IntN(200)) * time.Second)
		to := Device{MAC: macs[rng.IntN(len(macs))]}
		for _, i := range rng.Perm(8)[:1+rng.IntN(4)] {
			a := netip.AddrFrom4([4]byte{10, 0, 4, byte(i)})
			if i >= 5 {
				a = netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: byte(i)})
			}
			if to.Addresses = append(to.Addresses, a); to.MAC == "" {
				break
			}
		}
		if rng.IntN(4) == 0 {
			to = Device{Shared: []string{"kids", "lab"}[rng.IntN(2)]}
		}
		found := map[netip.Addr]time.Duration{}
		for range rng.IntN(3) {
			d := numbered(rng.IntN(6))
			if rng.IntN(2) == 0 {
				d = netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 1, 15: byte(rng.IntN(6))})
			}
			found[d] = time.Duration(rng.IntN(3000)) * time.Second
		}
		change(t, table, to, found, now)
		checkTable(t, table)
		for destination := range found {
			asks := key{shared: to.Shared, destination: destination}
			if to.Shared == "" {
				asks.client = to.Addresses[0]
			}
			if (to.Shared != "" || asks.client.Is4() == destination.Is4()) && !table.until(asks).After(now) {
				t.Fatalf("%v asked for %v, which is not open to it", asks, destination)
			}
		}
	}
}

// What a device looked up over one family is open to its first address of the other.
func TestADevicesFirstAddressOfTheOtherFamily(t *testing.T) {
	table := New()
	opened, _ := change(t, table, Device{MAC: phone, Addresses: []netip.Addr{clientA}}, addresses(answers(t, address(dest6, 60))), t0)
	want(t, "opened without an IPv6 address", opened)
	opened, closed := change(t, table, Device{MAC: phone, Addresses: []netip.Addr{phoneV6, clientA}}, nil, t0)
	want(t, "opened with it", opened, "2001:db8:1::7>2001:db8:2::1 until 11m0s")
	want(t, "closed with it", closed)
}

// More addresses than a device can have: those it has stay, and each other one is a device of its own.
func TestMoreAddressesThanADeviceHas(t *testing.T) {
	table := New()
	many := Device{MAC: phone}
	for i := range maxAddresses + 2 {
		many.Addresses = append(many.Addresses, numbered(i))
	}
	opened, _ := change(t, table, many, addresses(answers(t, address(dest1, 60))), t0)
	if len(opened) != maxAddresses {
		t.Fatalf("opened %d, want %d", len(opened), maxAddresses)
	}
	last := many.Addresses[maxAddresses+1]
	many.Addresses = append([]netip.Addr{last}, many.Addresses[:maxAddresses+1]...)
	for range 2 { // each with its own from here on
		opened, closed := change(t, table, many, addresses(answers(t, address(dest2, 60))), t0)
		want(t, "closed by one more", closed)
		if len(opened) > 0 {
			want(t, "opened by one more", opened, last.String()+">192.0.2.2 until 11m0s")
		}
	}
	if checkTable(t, table); len(table.most) != 2 {
		t.Fatalf("%d devices, want 2", len(table.most))
	}
	// one that is gone leaves its place
	many.Addresses = many.Addresses[:maxAddresses+1]
	many.Addresses = slices.Delete(many.Addresses, 1, 2)
	change(t, table, many, nil, t0)
	if checkTable(t, table); len(table.most) != 1 || table.until(key{client: last, destination: dest1}).IsZero() {
		t.Fatalf("%d devices, want 1 that has what both had", len(table.most))
	}
}

// What the firewall had open is taken over for the device by now, for the longer time, and within its limits.
func TestAPinholeOfTheFirewallIsTakenOver(t *testing.T) {
	table := New()
	change(t, table, Device{MAC: phone, Addresses: []netip.Addr{clientA, clientB}}, addresses(answers(t, address(dest1, 60))), t0)
	table.adopt(Pinhole{Client: clientA, Destination: dest1, Expires: t0.Add(time.Minute)})
	table.adopt(Pinhole{Client: clientA, Destination: dest2, Expires: t0.Add(time.Hour)})
	table.adopt(Pinhole{Client: phoneV6, Destination: dest6, Expires: t0.Add(time.Hour)})
	all := slices.Collect(table.Pinholes())
	want(t, "open", all, "10.0.2.3>192.0.2.1 until 11m0s", "10.0.2.3>192.0.2.2 until 1h0m0s", "10.0.2.4>192.0.2.1 until 11m0s",
		"10.0.2.4>192.0.2.2 until 1h0m0s", "2001:db8:1::7>2001:db8:2::1 until 1h0m0s")
	for i := range maxTotal {
		table.adopt(Pinhole{Client: phoneV6, Destination: netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 1, 14: byte(i >> 8), 15: byte(i)}), Expires: t0.Add(2 * time.Hour)})
	}
	if checkTable(t, table); !table.until(key{client: phoneV6, destination: dest6}).IsZero() {
		t.Fatal("at the limit, not the one closest to its expiry made room")
	}
}

// A device with all there are that gets another address shares what is open for the longest.
func TestADeviceAtTheLimitGetsAnotherAddress(t *testing.T) {
	table := New()
	fill(t, table, clientA, 1, maxTotal, 1000)
	opened, closed := change(t, table, Device{MAC: phone, Addresses: []netip.Addr{clientA, clientB}}, nil, t0)
	if len(opened) != maxTotal/2 || len(closed) != maxTotal/2 || table.size != maxTotal {
		t.Fatalf("opened %d and closed %d, %d are open; want half of the limit %d twice, and the limit", len(opened), len(closed), table.size, maxTotal)
	}
	if table.until(key{client: clientB, destination: numbered(maxTotal)}).IsZero() || !table.until(key{client: clientA, destination: numbered(1)}).IsZero() {
		t.Fatal("not those that are open for the longest are left")
	}
	// An address of the other family takes nothing from it but the room of its own.
	_, closed = change(t, table, Device{MAC: phone, Addresses: []netip.Addr{clientA, clientB, phoneV6}}, nil, t0)
	want(t, "closed by an address of the other family", closed)
}

// A host on one network can take the MAC address of a device on another: it is a device of its own all the same.
func TestTheSameMACAddressOnAnotherInterfaceIsAnotherDevice(t *testing.T) {
	table := New()
	reply := addresses(answers(t, address(dest1, 60)))
	table.openFor(Device{MAC: "02:00:00:00:00:01", Interface: "igb1", Addresses: []netip.Addr{clientA}}, reply, t0)
	table.openFor(Device{MAC: "02:00:00:00:00:01", Interface: "igb2", Addresses: []netip.Addr{clientB}}, addresses(answers(t, address(dest2, 60))), t0)
	checkTable(t, table)
	want(t, "each has its own", slices.Collect(table.Pinholes()), "10.0.2.3>192.0.2.1 until 11m0s", "10.0.2.4>192.0.2.2 until 11m0s")
}

// What clients share is one pinhole for each destination, whatever its family and however many they are. It expires and makes room as that of a
// device does, is taken over from the firewall, and goes once nobody shares by it.
func TestWhatIsSharedIsOnePinhole(t *testing.T) {
	table, kids := New(), Device{Shared: "kids"}
	opened, _ := change(t, table, kids, addresses(answers(t, address(dest1, 60), address(dest6, 120))), t0)
	want(t, "opened", opened, "kids>192.0.2.1 until 11m0s", "kids>2001:db8:2::1 until 12m0s")
	opened, _ = change(t, table, Device{Addresses: []netip.Addr{clientA}}, addresses(answers(t, address(dest1, 60))), t0)
	want(t, "opened to one client beside it", opened, "10.0.2.3>192.0.2.1 until 11m0s")
	_, closed := change(t, table, kids, nil, t0.Add(11*time.Minute))
	want(t, "expired", closed, "10.0.2.3>192.0.2.1 until 11m0s", "kids>192.0.2.1 until 11m0s")

	table.adopt(Pinhole{Shared: "lab", Destination: dest2, Expires: t0.Add(time.Hour)})
	want(t, "taken over", slices.Collect(table.Pinholes()), "kids>2001:db8:2::1 until 12m0s", "lab>192.0.2.2 until 1h0m0s")
	checkTable(t, table)
	table.retain([]link.PinholeShare{{ID: "lab"}})
	want(t, "with one that shares", slices.Collect(table.Pinholes()), "lab>192.0.2.2 until 1h0m0s")
	for i := range maxTotal {
		table.openFor(kids, map[netip.Addr]time.Duration{numbered(i): time.Duration(i) * time.Millisecond}, t0)
	}
	if checkTable(t, table); table.size != maxTotal || table.until(key{shared: "lab", destination: dest2}).IsZero() || !table.until(key{shared: "kids", destination: numbered(0)}).IsZero() {
		t.Fatalf("%d are open; want the limit, by the room that the one with the most made", table.size)
	}
}
