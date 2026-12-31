package dns

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// The rules that hold for every reply, whichever way it takes (#4401): each path has tests of its own, and a rule that only one of them
// checks is how #6538 and #6542 stayed unseen.

// conformRig is Standalone with the real decider, on every transport, with a server that records what it is asked.
type conformRig struct {
	ask  map[string]func(source string, wire []byte) []byte // by transport
	mu   sync.Mutex
	seen [][]byte
}

// asked are the queries the server saw since the last call.
func (r *conformRig) asked() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := r.seen
	r.seen = nil
	return seen
}

var conformTransports = []string{"UDP", "TCP", "DoT", "DoH", "DoQ"}

func newConformRig(t *testing.T) *conformRig {
	t.Helper()
	r := &conformRig{}
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		buf := make([]byte, maxWire)
		for {
			n, from, err := server.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			r.seen = append(r.seen, bytes.Clone(buf[:n]))
			r.mu.Unlock()
			_, _ = server.WriteToUDPAddrPort(conformAnswer(t, buf[:n]), from)
		}
	}()
	tr := newTraceRig(t, func(r *traceRig) {
		r.config.Unbound = ""
		r.set.Feeds = append(r.set.Feeds, dnsbl.Feed{Name: "NX", Group: "DNSBL_NX", LogFlag: "3", Rows: []string{"nx.example"}},
			dnsbl.Feed{Name: "Empty", Group: "DNSBL_Empty", LogFlag: "5", Rows: []string{"empty.example", strings.TrimSuffix(conformLongest, ".")}})
		r.set.SafeSearch = append(r.set.SafeSearch, dnsbl.SafeSearch{Host: "doh.example", A: "nxdomain", AAAA: "nxdomain", List: "doh"})
		r.config.Forward = forward.Config{CacheMax: time.Hour, CacheSize: 1000, LocalDomain: "lan.example",
			Servers: []forward.Server{{Transport: forward.UDP, Addr: server.LocalAddr().(*net.UDPAddr).AddrPort()}}}
	})
	tr.g.SetACL(aclRows(t, aclMixed))

	l, err := bindPlain("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	g, m := tr.g.srv.g, newTLSMaterial(t)
	g.setLimits(Limits{Idle: 5 * time.Minute}) // a connection waits for the rows of the transports before it
	g.serve(l)
	plain := &rig{t: t, g: g, addr: l.addr(), logs: &capturedLog{}}
	dot, doh, doq := plain.serveDoT(m), plain.serveDoH(m), plain.serveDoQ(m)
	// one connection for each transport, but for the client that is refused: the gateway may hang up on it
	tcp, dotConn, dohConn, doqConn := plain.tcpClient(clientAllowed), dialDoT(t, dot, m, clientAllowed),
		newDoHClient(t, doh, m, dohOptions{source: clientAllowed, h2: true}), dialDoQ(t, doq, m, clientAllowed)
	stream := func(c net.Conn, wire []byte) []byte {
		tcpSend(t, c, wire)
		return tcpReply(t, c)
	}
	post := func(c *dohClient, wire []byte) []byte {
		_, body := c.do(c.post(dohPath, dohMediaType, wire))
		return body
	}
	r.ask = map[string]func(string, []byte) []byte{
		"UDP": func(source string, wire []byte) []byte { return plain.roundTrip(transports[0], source, wire) },
		"TCP": func(source string, wire []byte) []byte {
			if source == clientAllowed {
				return stream(tcp, wire)
			}
			return plain.roundTrip(transports[1], source, wire)
		},
		"DoT": func(source string, wire []byte) []byte {
			if source == clientAllowed {
				return stream(dotConn, wire)
			}
			return stream(dialDoT(t, dot, m, source), wire)
		},
		"DoH": func(source string, wire []byte) []byte {
			if source == clientAllowed {
				return post(dohConn, wire)
			}
			return post(newDoHClient(t, doh, m, dohOptions{source: source, h2: true}), wire)
		},
		"DoQ": func(source string, wire []byte) []byte {
			if source == clientAllowed {
				return doqConn.query(wire)
			}
			return dialDoQ(t, doq, m, source).query(wire)
		},
	}
	return r
}

// conformAnswer is the server's reply: 1000 bytes of text below big.example and 1250 below huge.example, NXDOMAIN with an SOA record below
// gone.example, SERVFAIL below broken.example, an alias of the blocked tracker.example below alias.example, and one address for any other name. It has the OPT record of the query, with an option of the server's own.
func conformAnswer(t *testing.T, wire []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(wire); err != nil {
		t.Errorf("the server got %x: %v", wire, err)
		return nil
	}
	m.Response, m.RecursionAvailable = true, true
	q := m.Questions[0]
	head := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 300}
	_, below, _ := strings.Cut(strings.ToLower(q.Name.String()), ".")
	switch below {
	case "big.example.":
		m.Answers = []dnsmessage.Resource{{Header: head, Body: &dnsmessage.TXTResource{TXT: slices.Repeat([]string{strings.Repeat("x", 250)}, 4)}}}
	case "huge.example.":
		m.Answers = []dnsmessage.Resource{{Header: head, Body: &dnsmessage.TXTResource{TXT: slices.Repeat([]string{strings.Repeat("x", 250)}, 5)}}}
	case "gone.example.":
		m.RCode = dnsmessage.RCodeNameError
		m.Authorities = []dnsmessage.Resource{local.SOA(dnsmessage.MustNewName("example."), 60)}
	case "alias.example.":
		m.Answers = []dnsmessage.Resource{{Header: head, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("tracker.example.")}},
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("tracker.example."), Class: head.Class, TTL: head.TTL}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}}}}
	case "broken.example.":
		m.RCode = dnsmessage.RCodeServerFailure
	default:
		m.Answers = []dnsmessage.Resource{{Header: head, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}}}}
	}
	for _, rr := range m.Additionals {
		rr.Body.(*dnsmessage.OPTResource).Options = []dnsmessage.Option{{Code: 3, Data: []byte("server")}}
	}
	out, err := m.Pack()
	if err != nil {
		t.Error(err)
	}
	return out
}

// conformShape is how a query is put, whatever it asks.
type conformShape struct {
	name           string
	rd, cd, ad, do bool
	size           uint16 // of the OPT record; 0: none
	options        []dnsmessage.Option
	asBefore       bool // a server is asked the same for it as for a shape above, so its answer is in the cache (#6551)
}

var conformShapes = []conformShape{
	{name: "no EDNS", rd: true},
	{name: "no EDNS, no RD"},
	{name: "no EDNS, AD", rd: true, ad: true},
	{name: "EDNS with 100 bytes", rd: true, size: 100, asBefore: true}, // below 512 counts as 512 (RFC 6891 6.2.3)
	{name: "EDNS with 4096 bytes, DO", rd: true, do: true, size: 4096},
	{name: "EDNS with 900 bytes, CD, options", rd: true, cd: true, size: 900,
		options: []dnsmessage.Option{{Code: ednsCookie, Data: []byte("12345678")}, {Code: 8, Data: []byte{0, 1, 24, 0, 198, 51, 100}}}},
}

func (s conformShape) query(t *testing.T, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: s.rd, CheckingDisabled: s.cd, AuthenticData: s.ad},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}}
	if s.size != 0 {
		var h dnsmessage.ResourceHeader
		if err := h.SetEDNS0(int(s.size), dnsmessage.RCodeSuccess, s.do); err != nil {
			t.Fatal(err)
		}
		m.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{Options: s.options}}}
	}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// conformLongest is a blocked name as long as one can be.
var conformLongest = strings.Repeat(strings.Repeat("x", 63)+".", 3) + strings.Repeat("x", 47) + ".empty.example."

// The extended DNS errors of a blocked name (RFC 8914 4).
const (
	edeForged  = 4
	edeBlocked = 15
)

// conformPaths are the ways to an answer. The question of the reply must keep the capitals of the name.
var conformPaths = []struct {
	what, source, name string
	typ                dnsmessage.Type
	rcode              dnsmessage.RCode
	empty              bool // no answer, so an SOA record (RFC 2308 3)
	upstream           bool // a server is asked, for a name of each transport's own below this one
	size               int  // of the text in the answer
	why                int  // the extended DNS error (RFC 8914); 0: none
}{
	{"a client that the ACL refuses", clientRefused, "Www.example.", dnsmessage.TypeA, dnsmessage.RCodeRefused, false, false, 0, 0},
	{"discovery", clientAllowed, "_dns.Resolver.arpa.", dnsmessage.TypeSVCB, dnsmessage.RCodeSuccess, true, false, 0, 0},
	{"the DNS name", clientAllowed, "Fw.example.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, false, 0, 0},
	{"the DNS name, no data", clientAllowed, "Fw.example.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, true, false, 0, 0},
	{"a local record", clientAllowed, "Nas.example.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, false, 0, 0},
	{"a local record, no data", clientAllowed, "Nas.example.", dnsmessage.TypeMX, dnsmessage.RCodeSuccess, true, false, 0, 0},
	{"a name that means nothing outside", clientAllowed, "Printer.home.arpa.", dnsmessage.TypeA, dnsmessage.RCodeNameError, true, false, 0, 0},
	{"an unknown name of the system's domain", clientAllowed, "Printer.lan.example.", dnsmessage.TypeA, dnsmessage.RCodeNameError, true, false, 0, 0},
	{"the reverse of a private address", clientAllowed, "1.2.168.192.In-addr.arpa.", dnsmessage.TypePTR, dnsmessage.RCodeNameError, true, false, 0, 0},
	{"localhost", clientAllowed, "Localhost.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, false, 0, 0},
	{"a blocked name", clientAllowed, "Ads.example.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, false, 0, edeForged},
	{"a blocked name, no data", clientAllowed, "Ads.example.", dnsmessage.TypeMX, dnsmessage.RCodeSuccess, true, false, 0, edeBlocked},
	{"a blocked name, IPv6", clientAllowed, "Ads.example.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, false, false, 0, edeForged},
	{"a name blocked with NXDOMAIN", clientAllowed, "Nx.example.", dnsmessage.TypeA, dnsmessage.RCodeNameError, false, false, 0, edeBlocked},
	{"a name blocked with NODATA", clientAllowed, "Empty.example.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, true, false, 0, edeBlocked},
	{"a blocked name of 255 bytes", clientAllowed, conformLongest, dnsmessage.TypeA, dnsmessage.RCodeSuccess, true, false, 0, edeBlocked},
	{"a name with a blocked CNAME target", clientAllowed, "Alias.example.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, true, 0, edeForged},
	{"a blocked server for DNS over HTTPS", clientAllowed, "Doh.example.", dnsmessage.TypeA, dnsmessage.RCodeNameError, false, false, 0, edeBlocked},
	{"No AAAA", clientAllowed, "V4.example.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, true, false, 0, 0},
	{"SafeSearch", clientAllowed, "Search.example.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, false, 0, 0},
	{"a relayed answer", clientAllowed, "Www.example.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, true, 0, 0},
	{"a relayed answer of 1000 bytes", clientAllowed, "Big.example.", dnsmessage.TypeTXT, dnsmessage.RCodeSuccess, false, true, 1000, 0},
	{"a relayed answer above 1232 bytes", clientAllowed, "Huge.example.", dnsmessage.TypeTXT, dnsmessage.RCodeSuccess, false, true, 1250, 0},
	{"a relayed NXDOMAIN", clientAllowed, "Gone.example.", dnsmessage.TypeA, dnsmessage.RCodeNameError, true, true, 0, 0},
	{"a relayed SERVFAIL", clientAllowed, "Broken.example.", dnsmessage.TypeA, dnsmessage.RCodeServerFailure, false, true, 0, 0},
	{"a zone transfer", clientAllowed, "Www.example.", 252, dnsmessage.RCodeRefused, false, false, 0, 0},
}

// Scenario (#4401): each query shape, over each transport, to each way that a query can be answered. Every reply keeps the same rules: its
// header and question, its EDNS (RFC 6891, RFC 3225), its SOA record (RFC 2308), its size (RFC 6891, RFC 9715) and its padding (RFC 7830,
// RFC 8467, RFC 9250), and says why a name is blocked (RFC 8914, #6550). A name that stays here is asked of no server, and a relayed answer but SERVFAIL comes from the cache the second time. The unit tests
// of forward have the rest of #4401: the TTL that counts down, the lifetime of a negative answer, and the padding towards a server.
func TestEveryReplyKeepsTheRulesOnEveryPathAndTransport(t *testing.T) {
	r, id := newConformRig(t), uint16(0x4401)
	for _, transport := range conformTransports {
		for _, p := range conformPaths {
			for _, s := range conformShapes {
				first := p.name
				if p.upstream {
					first = transport + "." + p.name
				}
				for i, name := range []string{first, strings.ToUpper(first)} {
					what := transport + ", " + p.what + ", " + s.name + ", " + name
					id++ // the cache gives a reply back under the id of each query
					if transport == "DoQ" {
						id = 0 // RFC 9250 4.2.1
					}
					query := s.query(t, id, name, p.typ)
					r.asked()
					wire := r.ask[transport](p.source, query)
					want := 0
					if p.upstream && (i == 0 && !s.asBefore || p.rcode == dnsmessage.RCodeServerFailure) {
						want = 1
					}
					if n := len(r.asked()); n != want {
						t.Errorf("%s: a server was asked %d times, want %d", what, n, want)
					}
					var m dnsmessage.Message
					if err := m.Unpack(wire); err != nil {
						t.Errorf("%s: %x: %v", what, wire, err)
						continue
					}
					if m.ID != id || !m.Response || m.OpCode != 0 || !m.RecursionAvailable || m.RecursionDesired != s.rd || m.CheckingDisabled != s.cd || m.RCode != p.rcode {
						t.Errorf("%s: header %+v, want that of %+v with %v", what, m.Header, s, p.rcode)
					}
					if n := 12 + len(name) + 5; len(wire) < n || !bytes.Equal(wire[12:n], query[12:n]) {
						t.Errorf("%s: question %x, want that of %x", what, wire, query)
					}
					if p.empty && (len(m.Answers) != 0 || len(m.Authorities) != 1 || m.Authorities[0].Header.Type != dnsmessage.TypeSOA) {
						t.Errorf("%s: answers %+v, authority %+v, want an SOA record alone", what, m.Answers, m.Authorities)
					}

					if p.rcode != dnsmessage.RCodeSuccess && len(m.Answers) != 0 {
						t.Errorf("%s: answers %+v with an error", what, m.Answers)
					}

					encrypted, limit := transport != "UDP" && transport != "TCP", maxWire
					if transport == "UDP" {
						limit = min(max(int(s.size), 512), 1232)
					}
					cut := limit < p.size
					if len(wire) > limit || m.Truncated != cut || !p.empty && p.rcode == dnsmessage.RCodeSuccess && (len(m.Answers) == 0) != cut {
						t.Errorf("%s: %d bytes of at most %d, TC %t, %d answers", what, len(wire), limit, m.Truncated, len(m.Answers))
					}

					var opts []dnsmessage.Resource
					for _, rr := range m.Additionals {
						if rr.Header.Type == dnsmessage.TypeOPT {
							opts = append(opts, rr)
						}
					}
					if s.size == 0 {
						if len(opts) != 0 {
							t.Errorf("%s: OPT records %+v for a client without EDNS", what, opts)
						}
						continue
					}
					if len(opts) != 1 || opts[0].Header.DNSSECAllowed() != s.do {
						t.Errorf("%s: OPT records %+v, want one with DO %t", what, opts, s.do)
						continue
					}
					var why, wantWhy []byte
					for _, o := range opts[0].Body.(*dnsmessage.OPTResource).Options {
						if o.Code == ednsError {
							why = append(why, o.Data...)
						}
					}
					if p.why != 0 {
						wantWhy = []byte{0, byte(p.why)} // the code alone: the reply names no list, policy or user
					}
					if !bytes.Equal(why, wantWhy) {
						t.Errorf("%s: extended DNS error %x, want %x", what, why, wantWhy)
					}
					padded := slices.ContainsFunc(opts[0].Body.(*dnsmessage.OPTResource).Options, func(o dnsmessage.Option) bool { return o.Code == ednsPadding })
					if padded != encrypted || encrypted && len(wire)%468 != 0 {
						t.Errorf("%s: %d bytes, padded %t", what, len(wire), padded)
					}
				}
			}
		}
	}
}

// Scenario (#4401): a query that pfB-DNS refuses gets the same error for a name that it answers itself as for any other name, on every
// transport: BADVERS for another EDNS version (RFC 6891 6.1.3), FORMERR for two OPT records (RFC 6891 6.1.1) and for an option cut short,
// REFUSED for a zone transfer. A name that DNSBL decides is not here: a query that it can read gets DNSBL's answer. In Unbound mode
// Unbound answers such a query.
func TestAQueryThatIsRefusedIsRefusedForEveryName(t *testing.T) {
	r := newConformRig(t)
	for _, name := range []string{"www.example.", "nas.example.", "fw.example.", "resolver.arpa.", "printer.home.arpa.", "localhost."} {

		plain, edns := conformShapes[0], conformShape{rd: true, do: true, size: 4096}
		version := edns.query(t, 0, name, dnsmessage.TypeA)
		version[len(version)-5] = 1
		two := edns.query(t, 0, name, dnsmessage.TypeA)
		two = append(two, two[len(two)-11:]...)
		two[11] = 2
		short := append(edns.query(t, 0, name, dnsmessage.TypeA), 0, ednsCookie, 0, 8, 1)
		binary.BigEndian.PutUint16(short[len(short)-7:], 5)
		opcode := plain.query(t, 0, name, dnsmessage.TypeA)
		opcode[2] |= 2 << 3 // STATUS
		for _, c := range []struct {
			what  string
			wire  []byte
			rcode int
		}{
			{"EDNS version 1", version, 16},
			{"two OPT records", two, int(dnsmessage.RCodeFormatError)},
			{"an option cut short", short, int(dnsmessage.RCodeFormatError)},
			{"AXFR", plain.query(t, 0, name, 252), int(dnsmessage.RCodeRefused)},
			{"IXFR", edns.query(t, 0, name, 251), int(dnsmessage.RCodeRefused)},
			{"opcode STATUS", opcode, int(dnsmessage.RCodeNotImplemented)},
		} {
			for _, transport := range conformTransports {
				r.asked()
				wire := r.ask[transport](clientAllowed, bytes.Clone(c.wire))
				var m dnsmessage.Message
				if err := m.Unpack(wire); err != nil {
					t.Errorf("%s, %s, %s: %x: %v", transport, name, c.what, wire, err)
					continue
				}
				rcode := int(m.RCode)
				for _, rr := range m.Additionals {
					rcode |= int(rr.Header.TTL>>24) << 4
				}
				if rcode != c.rcode || !m.Response || wire[2]>>3&15 != c.wire[2]>>3&15 || len(m.Answers) != 0 || len(r.asked()) != 0 {
					t.Errorf("%s, %s, %s: rcode %d, %+v, want rcode %d and no server asked", transport, name, c.what, rcode, m, c.rcode)
				}
			}
		}
	}
}

// Scenario (#4401): what a server sees of a client's query, whatever transport the client uses: an id of its own (RFC 5452 9.2), pfB-DNS's
// OPT record with its UDP size, also for a client without one (RFC 6891 6.2.3, #6551), no option of the client (RFC 7871, RFC 7873), and RD, CD, AD and DO as the client set them. A client whose bits differ is not
// answered by the cached reply of another.
func TestAServerSeesTheQueryAndNotTheClient(t *testing.T) {
	r := newConformRig(t)
	for i, transport := range conformTransports {
		ids := map[uint16]bool{}
		name := string(rune('a'+i)) + ".www.example."
		for _, s := range conformShapes {
			query := s.query(t, 0, name, dnsmessage.TypeA)
			r.asked()
			r.ask[transport](clientAllowed, query)
			seen := r.asked()
			if s.asBefore {
				if len(seen) != 0 {
					t.Errorf("%s, %s: the server was asked %d times, want an answer from the cache", transport, s.name, len(seen))
				}
				continue
			}
			if len(seen) != 1 {
				t.Errorf("%s, %s: the server was asked %d times, want once", transport, s.name, len(seen))
				continue
			}
			ids[binary.BigEndian.Uint16(seen[0])] = true
			want := s
			want.options = nil
			want.size = 1232
			if w := want.query(t, 0, name, dnsmessage.TypeA); !bytes.Equal(seen[0][2:], w[2:]) {
				t.Errorf("%s, %s: the server saw %x, want %x after the id", transport, s.name, seen[0], w)
			}
		}
		if len(ids) < 2 {
			t.Errorf("%s: every query reached the server with the id %v, the client's being 0", transport, ids)
		}
	}
}
