package local

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func ask(t *testing.T, tb *Table, name string, qt dnsmessage.Type) (*dnsmessage.Message, []string) {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qt, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	out := tb.Answer(wire)
	if out == nil {
		return nil, nil
	}
	var m dnsmessage.Message
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rr := range m.Answers {
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			got = append(got, netip.AddrFrom4(b.A).String())
		case *dnsmessage.AAAAResource:
			got = append(got, netip.AddrFrom16(b.AAAA).String())
		case *dnsmessage.PTRResource:
			got = append(got, b.PTR.String())
		}
	}
	return &m, got
}

// Scenario (#4298 section 2): local names are answered with their addresses of the type asked, their addresses' PTRs with the first
// name that holds them, another type of a local name with NOERROR and no answer, and anything else not at all.
func TestTheLocalTableAnswersItsNamesAndTheirPTRs(t *testing.T) {
	tb := New([]Record{
		{Name: "NAS.home.arpa.", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fd00::10")}},
		{Name: "nas-alias.home.arpa", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}},
	})
	for _, c := range []struct {
		name string
		qt   dnsmessage.Type
		want []string // nil: not answered
	}{
		{"nas.home.arpa.", dnsmessage.TypeA, []string{"192.168.1.10"}},
		{"nas.home.arpa.", dnsmessage.TypeAAAA, []string{"fd00::10"}},
		{"nas.home.arpa.", dnsmessage.TypeMX, []string{}},
		{"10.1.168.192.in-addr.arpa.", dnsmessage.TypePTR, []string{"nas.home.arpa."}},
		{"0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.", dnsmessage.TypePTR, []string{"nas.home.arpa."}},
		{"other.home.arpa.", dnsmessage.TypeA, nil},
		{"11.1.168.192.in-addr.arpa.", dnsmessage.TypePTR, nil},
	} {
		m, got := ask(t, tb, c.name, c.qt)
		switch {
		case c.want == nil && m != nil:
			t.Errorf("%s %v: answered %v, want it left to the decider", c.name, c.qt, got)
		case c.want != nil && m == nil:
			t.Errorf("%s %v: not answered, want %v", c.name, c.qt, c.want)
		case c.want != nil && (!slices.Equal(got, c.want) || m.RCode != dnsmessage.RCodeSuccess || m.ID != 7):
			t.Errorf("%s %v: %v rcode %v id %d, want %v NOERROR id 7", c.name, c.qt, got, m.RCode, m.ID, c.want)
		}
	}
}

// Scenario: a name held twice with one address (a static mapping and its own lease, two aliases) answers that address once.
func TestANameAnswersEachOfItsAddressesOnce(t *testing.T) {
	a := netip.MustParseAddr("192.168.1.20")
	tb := New([]Record{{Name: "printer.home.arpa", Addrs: []netip.Addr{a}}, {Name: "Printer.home.arpa.", Addrs: []netip.Addr{a}}})
	if _, got := ask(t, tb, "printer.home.arpa.", dnsmessage.TypeA); !slices.Equal(got, []string{"192.168.1.20"}) {
		t.Errorf("A answers %v, want 192.168.1.20 once", got)
	}
}

// Scenario (#4298): Kea's leases come from its control socket; without it, from its lease file, the latest row of an address and
// only active, unexpired ones that name a host.
func TestKeaLeasesComeFromItsSocketElseItsLeaseFile(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "kea4.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		if string(buf[:n]) != `{"command":"lease4-get-all"}` {
			return
		}
		_, _ = c.Write([]byte(`{"result":0,"arguments":{"leases":[{"ip-address":"192.168.1.50","hostname":"laptop","state":0},` +
			`{"ip-address":"192.168.1.51","hostname":"declined","state":1},{"ip-address":"192.168.1.52","hostname":"","state":0}]}}`))
	}()
	file6 := filepath.Join(dir, "dhcp6.leases")
	now := time.Unix(2_000_000_000, 0)
	csv := "address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state\n" +
		"fd00::50,01,3600,2000003600,1,3600,0,1,128,0,0,phone,,0\n" +
		"fd00::51,01,3600,1999999999,1,3600,0,1,128,0,0,expired,,0\n" +
		"fd00::52,01,3600,2000003600,1,3600,0,1,128,0,0,old,,0\n" +
		"fd00::52,01,3600,2000003600,1,3600,0,1,128,0,0,,,0\n"
	if err := os.WriteFile(file6, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reads := Kea{Socket4: sock, Socket6: filepath.Join(dir, "absent.sock"), File6: file6, Now: func() time.Time { return now }}.Read(ctx)
	for i, want := range [][]Lease{{{"laptop", netip.MustParseAddr("192.168.1.50")}}, {{"phone", netip.MustParseAddr("fd00::50")}}} {
		if reads[i].Err != nil || !slices.Equal(reads[i].Leases, want) {
			t.Errorf("family %d: leases %v error %v, want %v", i, reads[i].Leases, reads[i].Err, want)
		}
	}
}

// Scenario (#4419): each family reads as itself. A socket that fails falls back to the file only when the file holds a lease (Kea's
// lease file cleanup leaves the live file with only its header for a while); a family with no paths, or only a file that does
// not exist, reads as no leases; a file that cannot be parsed is a failure.
func TestKeaReadsEachFamilyApart(t *testing.T) {
	dir := t.TempDir()
	head := "address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state\n"
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	headerOnly := write("header.leases", head)
	oneLease := write("one.leases", head+"fd00::50,01,3600,2000003600,1,3600,0,1,128,0,0,phone,,0\n")
	broken := write("broken.leases", "")
	dead := filepath.Join(dir, "dead.sock")
	now := func() time.Time { return time.Unix(2_000_000_000, 0) }
	phone := []Lease{{"phone", netip.MustParseAddr("fd00::50")}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, c := range []struct {
		name    string
		k       Kea
		v4, v6  []Lease
		v4Fails bool
		v6Fails bool
	}{
		{"a dead socket and a header-only file", Kea{Socket4: dead, File4: headerOnly, Now: now}, nil, nil, true, false},
		{"a dead socket and a file with a lease", Kea{Socket6: dead, File6: oneLease, Now: now}, nil, phone, false, false},
		{"a dead socket and no file", Kea{Socket4: dead, File4: filepath.Join(dir, "absent")}, nil, nil, true, false},
		{"only a header-only file", Kea{File4: headerOnly, Now: now}, nil, nil, false, false},
		{"only a file that does not exist", Kea{File6: filepath.Join(dir, "absent")}, nil, nil, false, false},
		{"a file that cannot be parsed", Kea{File6: broken}, nil, nil, false, true},
		{"no paths", Kea{}, nil, nil, false, false},
	} {
		r := c.k.Read(ctx)
		if (r[0].Err != nil) != c.v4Fails || (r[1].Err != nil) != c.v6Fails || !slices.Equal(r[0].Leases, c.v4) || !slices.Equal(r[1].Leases, c.v6) {
			t.Errorf("%s: IPv4 %v (error %v), IPv6 %v (error %v); want IPv4 %v failing %t, IPv6 %v failing %t", c.name,
				r[0].Leases, r[0].Err, r[1].Leases, r[1].Err, c.v4, c.v4Fails, c.v6, c.v6Fails)
		}
		if paths := c.k.Paths(); r[0].From != paths[0] || r[1].From != paths[1] {
			t.Errorf("%s: read from %q, want the configured paths %q", c.name, [2]string{r[0].From, r[1].From}, paths)
		}
	}
}

// Scenario (#4419 review): Given a Kea whose IPv4 socket takes the command and never answers, When both families are read under
// one budget, Then IPv6, whose socket answers, still reads its leases: a hung family cannot use up the other's time.
func TestAHungFamilyLeavesTheOtherItsShareOfTheBudget(t *testing.T) {
	dir := t.TempDir()
	hung := silentKea(t, filepath.Join(dir, "kea4.sock"))
	six := filepath.Join(dir, "kea6.sock")
	l, err := net.Listen("unix", six)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 256))
			_, _ = c.Write([]byte(`{"result":0,"arguments":{"leases":[{"ip-address":"fd00::5","hostname":"phone","state":0}]}}`))
			_ = c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := Kea{Socket4: hung, Socket6: six}.Read(ctx)
	if want := []Lease{{"phone", netip.MustParseAddr("fd00::5")}}; r[1].Err != nil || !slices.Equal(r[1].Leases, want) {
		t.Errorf("IPv6: leases %v error %v, want %v read in its share of the budget", r[1].Leases, r[1].Err, want)
	}
	if r[0].Err == nil {
		t.Errorf("IPv4 read %v with no error from a socket that never answers", r[0].Leases)
	}
}

// silentKea is a unix socket at path that takes each command and never answers, until the test ends.
func silentKea(t *testing.T, path string) string {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	return path
}

// Scenario (#4419 review): Given only an IPv4 socket, When it answers after more than half of the budget, Then IPv4 still reads
// its leases: a family with no socket takes no share of the time.
func TestALoneSocketKeepsTheWholeBudget(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "kea4.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Read(make([]byte, 256))
		time.Sleep(1400 * time.Millisecond) // past half of the 2 s budget, within the whole of it
		_, _ = c.Write([]byte(`{"result":0,"arguments":{"leases":[{"ip-address":"192.168.1.50","hostname":"printer","state":0}]}}`))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := Kea{Socket4: sock}.Read(ctx)
	if want := []Lease{{"printer", netip.MustParseAddr("192.168.1.50")}}; r[0].Err != nil || !slices.Equal(r[0].Leases, want) {
		t.Errorf("IPv4 alone: leases %v error %v, want %v within the whole budget", r[0].Leases, r[0].Err, want)
	}
}
