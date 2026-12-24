package pinhole

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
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
		out = append(out, fmt.Sprintf("%s>%s until %s", p.Client, p.Destination, p.Expires.Sub(t0)))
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
			[]string{"10.0.2.3>192.0.2.1 until 11m0s", "10.0.2.3>2001:db8::1 until 15m0s"}},
		"behind a CNAME": {answers(t, alias, address(dest1, 60)), []string{"10.0.2.3>192.0.2.1 until 11m0s"}},
		"HTTPS hints":    {answers(t, https), []string{"10.0.2.3>192.0.2.1 until 12m0s", "10.0.2.3>192.0.2.2 until 12m0s", "10.0.2.3>2001:db8::1 until 12m0s"}},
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
			opened, closed := New().Open(clientA, c.reply, t0)
			want(t, "opened", opened, c.want...)
			want(t, "closed", closed)
		})
	}
}

// A pinhole is one client's: another client that did not ask has none, and gets its own when it asks.
func TestPinholesArePerClient(t *testing.T) {
	table, reply := New(), answers(t, address(dest1, 60))
	opened, _ := table.Open(clientA, reply, t0)
	want(t, "the first client", opened, "10.0.2.3>192.0.2.1 until 11m0s")
	opened, _ = table.Open(clientB, reply, t0.Add(time.Minute))
	want(t, "the second client", opened, "10.0.2.4>192.0.2.1 until 12m0s")
	_, closed := table.Open(clientB, nil, t0.Add(11*time.Minute))
	want(t, "closed when the first one expires", closed, "10.0.2.3>192.0.2.1 until 11m0s")
}

// One client is one client however its address is written.
func TestAClientsAddressFormsAreOneClient(t *testing.T) {
	table, reply := New(), answers(t, address(dest1, 60))
	table.Open(clientA, reply, t0)
	opened, _ := table.Open(netip.MustParseAddr("::ffff:10.0.2.3"), reply, t0)
	want(t, "the IPv4-mapped form", opened)
	table.Open(netip.MustParseAddr("fe80::1"), reply, t0)
	opened, _ = table.Open(netip.MustParseAddr("fe80::1%em0"), reply, t0)
	want(t, "the form with a zone", opened)
}

// The same address answered again is not a new pinhole: it lasts longer, and a shorter TTL never shortens it.
func TestAnotherReplyExtendsAndNeverShortens(t *testing.T) {
	table := New()
	table.Open(clientA, answers(t, address(dest1, 300)), t0)                                  // until 15m
	opened, closed := table.Open(clientA, answers(t, address(dest1, 0)), t0.Add(time.Minute)) // would be 11m
	want(t, "opened by a shorter TTL", opened)
	want(t, "closed by a shorter TTL", closed)
	_, closed = table.Open(clientA, nil, t0.Add(15*time.Minute-1))
	want(t, "closed before the longer expiry", closed)
	opened, _ = table.Open(clientA, answers(t, address(dest1, 60)), t0.Add(15*time.Minute-1))
	want(t, "opened while it lasts", opened)
	_, closed = table.Open(clientA, nil, t0.Add(26*time.Minute-2))
	want(t, "closed before the extended expiry", closed)
	_, closed = table.Open(clientA, nil, t0.Add(26*time.Minute-1))
	want(t, "closed at the extended expiry", closed, "10.0.2.3>192.0.2.1 until 25m59.999999999s")
}

// A reply that renews a pinhole which has just expired keeps it: no pinhole is told of as both opened and closed.
func TestAReplyRenewsAnExpiredPinhole(t *testing.T) {
	table, reply := New(), answers(t, address(dest1, 60))
	table.Open(clientA, reply, t0)
	opened, closed := table.Open(clientA, reply, t0.Add(11*time.Minute))
	want(t, "opened", opened)
	want(t, "closed", closed)
	_, closed = table.Open(clientA, nil, t0.Add(22*time.Minute))
	want(t, "closed at the new expiry", closed, "10.0.2.3>192.0.2.1 until 22m0s")
}

// numbered is the i-th address of a documentation prefix.
func numbered(i int) netip.Addr {
	a := netip.MustParseAddr("2001:db8::").As16()
	a[13], a[14], a[15] = byte(i>>16), byte(i>>8), byte(i)
	return netip.AddrFrom16(a)
}

// fill opens n pinholes for client, for the addresses from first on; the TTLs grow by a second from ttl.
func fill(t *testing.T, table *Table, client netip.Addr, first, n int, ttl uint32) {
	t.Helper()
	for done := 0; done < n; {
		var rrs []dnsmessage.Resource
		for ; len(rrs) < 256 && done < n; done++ {
			rrs = append(rrs, address(numbered(first+done), ttl+uint32(done)))
		}
		opened, closed := table.Open(client, answers(t, rrs...), t0)
		if len(opened) != len(rrs) || len(closed) != 0 {
			t.Fatalf("filling up to %d: opened %d of %d and closed %d", done, len(opened), len(rrs), len(closed))
		}
	}
}

// At a client's limit, its pinhole that is closest to its expiry makes room. Another client's, closer still, stays.
func TestAClientsLimitClosesItsPinholeClosestToExpiry(t *testing.T) {
	table := New()
	table.Open(clientB, answers(t, address(dest2, 1)), t0)
	fill(t, table, clientA, 1, 4096, 1000)
	// The first one is extended, so the second is now the closest.
	table.Open(clientA, answers(t, address(numbered(1), 90000)), t0)
	opened, closed := table.Open(clientA, answers(t, address(dest1, 60)), t0)
	want(t, "opened", opened, "10.0.2.3>192.0.2.1 until 11m0s")
	want(t, "closed", closed, "10.0.2.3>2001:db8::2 until 26m41s")
}

// At a client's limit, the addresses of one reply make no room for each other, nor does one that was open already.
func TestAtTheLimitEveryAddressOfTheReplyIsOpen(t *testing.T) {
	table := New()
	table.Open(clientA, answers(t, address(dest1, 1)), t0)
	fill(t, table, clientA, 1, 4095, 1000)
	three := answers(t, address(numbered(9000), 60), address(numbered(9001), 60), address(dest1, 60))
	opened, closed := table.Open(clientA, three, t0)
	want(t, "opened", opened, "10.0.2.3>2001:db8::2328 until 11m0s", "10.0.2.3>2001:db8::2329 until 11m0s")
	want(t, "closed", closed, "10.0.2.3>2001:db8::1 until 26m40s", "10.0.2.3>2001:db8::2 until 26m41s")
	opened, _ = table.Open(clientA, three, t0)
	want(t, "opened by the same reply again", opened)
}

// At the limit for all clients, the pinhole that is closest to its expiry makes room, whoever has it.
func TestTheTotalLimitClosesThePinholeClosestToExpiry(t *testing.T) {
	table := New()
	table.Open(clientB, answers(t, address(dest2, 1)), t0)
	client := netip.MustParseAddr("10.0.3.0")
	for left := 65536 - 1; left > 0; left -= 4096 {
		client = client.Next()
		fill(t, table, client, 1, min(left, 4096), 1000)
	}
	opened, closed := table.Open(clientA, answers(t, address(dest1, 60)), t0)
	want(t, "opened", opened, "10.0.2.3>192.0.2.1 until 11m0s")
	want(t, "closed", closed, "10.0.2.4>192.0.2.2 until 10m1s")
	// A client whose only pinhole makes room for its own next one.
	opened, closed = table.Open(clientA, answers(t, address(dest2, 60)), t0)
	want(t, "opened by the same client", opened, "10.0.2.3>192.0.2.2 until 11m0s")
	want(t, "closed for the same client", closed, "10.0.2.3>192.0.2.1 until 11m0s")
	// An expired pinhole makes room by itself.
	opened, closed = table.Open(clientB, answers(t, address(dest2, 60)), t0.Add(11*time.Minute))
	want(t, "opened after an expiry", opened, "10.0.2.4>192.0.2.2 until 22m0s")
	want(t, "closed after an expiry", closed, "10.0.2.3>192.0.2.2 until 11m0s")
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
			opened, _ := New().Open(clientA, reply, t0)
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
	table.Open(clientA, answers(t, address(dest1, 80000)), t0)
	_, closed := table.Open(clientA, nil, t0.Add(12*time.Hour))
	if len(closed) != 4095 {
		t.Fatalf("closed %d, want 4095", len(closed))
	}
	if held := cap(table.clients[clientA].entries); held > 16 {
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
				wantOpened = append(wantOpened, Pinhole{client, p.destination, expires})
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
			wantClosed = append(wantClosed, Pinhole{p.client, p.destination, expires})
			delete(model, p)
		}
		opened, closed := table.Open(client, answers(t, rrs...), now)
		want(t, fmt.Sprintf("step %d: opened", step), opened, told(wantOpened)...)
		want(t, fmt.Sprintf("step %d: closed", step), closed, told(wantClosed)...)
		if len(table.clients) != len(clients) || len(table.all.entries) != len(model) {
			t.Fatalf("step %d: the table holds %d clients and %d pinholes, want %d and %d", step, len(table.clients), len(table.all.entries), len(clients), len(model))
		}
		for _, e := range table.open {
			if table.all.entries[e.at[inAll]] != e || table.clients[e.Client].entries[e.at[inClient]] != e {
				t.Fatalf("step %d: a queue does not hold the pinhole to %s where it says", step, e.Destination)
			}
		}
	}
}

// Replies of many clients at once are tracked without a race (go test -race).
func TestConcurrentReplies(t *testing.T) {
	table, reply := New(), answers(t, address(dest1, 60), address(dest2, 60))
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	for i := range 64 {
		wg.Go(func() {
			opened, _ := table.Open(netip.AddrFrom4([4]byte{10, 0, 4, byte(i % 8)}), reply, t0)
			mu.Lock()
			total += len(opened)
			mu.Unlock()
		})
	}
	wg.Wait()
	if total != 16 {
		t.Fatalf("64 replies to 8 clients with 2 addresses opened %d pinholes, want 16", total)
	}
}
