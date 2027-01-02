package eventlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/syslogport"
)

const (
	countryDB = "../dns/decider/testdata/GeoLite2-Country-Test.mmdb"
	asnDB     = "../geoip/testdata/asn-test.mmdb"
)

// rig is a Log over a temporary folder, its settings and names a test's to change.
type rig struct {
	*Log
	t        *testing.T
	dir      string
	settings atomic.Pointer[Settings]
	on       atomic.Bool // the security events' toggle
	unnamed  bool        // the platform's names are the test's to give
	syslog   *net.UnixConn

	mu     sync.Mutex
	logged []string
}

// start runs a Log whose configuration set changes first.
func start(t *testing.T, set func(*rig, *Config)) *rig {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfbev") // a socket's path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	r := &rig{t: t, dir: dir}
	r.settings.Store(&Settings{})
	socket := filepath.Join(dir, "syslog")
	if r.syslog, err = net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.syslog.Close() })
	security := syslogport.SecurityEvents(r.on.Load)
	security.Socket = socket
	c := Config{LogDir: dir, DBDir: dir, CCDir: filepath.Join(dir, "cc"), CountryDB: countryDB, ASNDB: asnDB, Zone: func() *time.Location { return time.UTC }, Security: security,
		Settings:    func() Settings { return *r.settings.Load() },
		ListsDigest: filepath.Join(dir, "lists.digest"),
		LookupAddr:  func(context.Context, string) ([]string, error) { return nil, nil },
		Logf: func(format string, args ...any) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.logged = append(r.logged, fmt.Sprintf(format, args...))
		}}
	if set != nil {
		set(r, &c)
	}
	r.Log = Start(t.Context(), c)
	if !r.unnamed {
		r.SetNames(platform.Firewall{})
	}
	t.Cleanup(r.Stop)
	return r
}

// said is what the Log logged.
func (r *rig) said() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.logged)
}

// lines are a log's rows.
func (r *rig) lines(log string) []string {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, log))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		r.t.Fatal(err)
	}
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// eventually fails the test when ok stays false: the deadline is only there for a Log that is stuck.
func (r *rig) eventually(what string, ok func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(time.Minute); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatalf("STUCK: %s; logged %q", what, r.said())
		}
	}
}

// rows waits until a log has n rows, and gives them.
func (r *rig) rows(log string, n int) []string {
	r.t.Helper()
	r.eventually(fmt.Sprintf("%s does not get %d rows", log, n), func() bool { return len(r.lines(log)) >= n })
	return r.lines(log)
}

// sent is the next line syslog got, without its header.
func (r *rig) sent() string {
	r.t.Helper()
	_ = r.syslog.SetReadDeadline(time.Now().Add(time.Minute))
	b := make([]byte, 4096)
	n, err := r.syslog.Read(b)
	if err != nil {
		r.t.Fatalf("no syslog line: %v", err)
	}
	header, text, _ := strings.Cut(string(b[:n]), "]: ")
	if !strings.HasPrefix(header, "<182>") || !strings.Contains(header, " pfblockerng[") { // local6, info
		r.t.Errorf("syslog header %q: want facility local6, severity info and the tag pfblockerng", header)
	}
	return strings.TrimSuffix(text, "\n")
}

// silent fails the test when syslog got a line for the rows written so far: an event's line is sent before its row is written. An expired
// deadline would have Read look at none.
func (r *rig) silent() {
	r.t.Helper()
	_ = r.syslog.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	b := make([]byte, 4096)
	if n, err := r.syslog.Read(b); err == nil {
		r.t.Errorf("syslog got %q", b[:n])
	}
}

// block is an inbound packet from host, blocked by a rule on pfB_X_v4.
func block(host string, dport uint16) firewall.Event {
	return firewall.Event{Time: time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC), Rule: firewall.Rule{ID: "1770000001", List: "pfB_X_v4", Side: firewall.Source},
		Action: firewall.Block, Interface: "em0", Direction: firewall.In, Protocol: firewall.Protocol{Number: 17, Name: "udp"},
		Source: netip.MustParseAddr(host), Destination: netip.MustParseAddr("192.168.89.2"), Ports: &firewall.Ports{Source: 1, Destination: dport}}
}

// column is a column of each row: 8 the source, 13 the country, 15 the entry, 16 the feed, 17 the name.
func column(rows []string, n int) []string {
	var out []string
	for _, r := range rows {
		out = append(out, strings.Split(r, ",")[n])
	}
	return out
}

// Core writes the recorded PHP daemon rows and syslog lines, with each repeat row's own timestamp (#5485).
func TestTheCorpusMakesTheDaemonsRows(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/core/fixtures/firewall_events_corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Timezone   string
		ETHeader   string
		Lists      map[string][]string
		Interfaces map[string]string
		Clients    map[string]string
		Names      map[string]string
		Steps      []struct {
			What  string
			Event *firewall.Event
			DNS   []string
		}
		Logs   map[string][]string
		Syslog []string
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	zone, err := time.LoadLocation(corpus.Timezone)
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, func(r *rig, c *Config) {
		writeLists(t, r.dir, corpus.Lists)
		r.on.Store(true)
		r.settings.Store(&Settings{RDNS: true, ASN: true, ETHeader: corpus.ETHeader})
		c.Zone = func() *time.Location { return zone }
		c.LookupAddr = func(_ context.Context, addr string) ([]string, error) {
			if name := corpus.Names[addr]; name != "" {
				return []string{name + "."}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
		}
	})
	r.SetNames(platform.Firewall{Interfaces: corpus.Interfaces, Clients: corpus.Clients})
	dnsRows := slices.DeleteFunc(slices.Clone(corpus.Logs[unifiedLog]), func(row string) bool { // the steps' DNS rows, in order
		log, _, _ := strings.Cut(row, ",")
		return log == "Block" || log == "Permit" || log == "Match"
	})
	var events, rows, dns int
	var syslog []string
	for _, s := range corpus.Steps { // one at a time: a row that waits for its name is written after later ones
		if s.Event != nil {
			if err := s.Event.Check(); err != nil {
				t.Fatalf("%s: %v", s.What, err)
			}
			events++
			r.Events([]firewall.Event{*s.Event})
		} else {
			r.DNSRow(dnsRows[dns], s.DNS)
			dns++
		}
		if s.Event != nil || s.DNS[0] == dnsblRow {
			syslog = append(syslog, r.sent())
		} else {
			rows++
		}
	}
	r.rows(unifiedLog, len(corpus.Logs[unifiedLog]))
	r.silent()
	for log, want := range corpus.Logs {
		if got := r.lines(log); !reflect.DeepEqual(got, want) {
			t.Errorf("%s\ngot  %s\nwant %s", log, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
		}
	}
	if !slices.Equal(syslog, corpus.Syslog) {
		t.Errorf("syslog\ngot  %s\nwant %s", strings.Join(syslog, "\n     "), strings.Join(corpus.Syslog, "\n     "))
	}
	if events == 0 || rows == 0 || len(corpus.Logs) != 4 || len(r.said()) > 0 {
		t.Errorf("%d events, %d other rows, %d logs, logged %q: the corpus is not whole", events, rows, len(corpus.Logs), r.said())
	}
}

// An Update that moves an address to another feed has the next event name that one.
func TestTheNextEventNamesTheFeedOfTheListsPublishedNow(t *testing.T) {
	r := start(t, func(r *rig, _ *Config) {
		writeLists(t, r.dir, map[string][]string{"deny/Old_v4.txt": {"192.0.2.1"}, "deny/New_v4.txt": {"192.0.2.2"}})
	})
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.rows("ip_block.log", 1)
	writeLists(t, r.dir, map[string][]string{"deny/Old_v4.txt": {"192.0.2.2"}, "deny/New_v4.txt": {"192.0.2.0/24"}})
	r.Events([]firewall.Event{block("192.0.2.1", 2)})
	r.rows("ip_block.log", 2)                       // the lists are not whole yet: the ones read last name the feed
	for _, digest := range []string{"old", "new"} { // replaced, as an Update does once its lists are published, before it ends
		writeLists(t, r.dir, map[string][]string{digest: {digest}})
		if err := os.Rename(filepath.Join(r.dir, digest), filepath.Join(r.dir, "lists.digest")); err != nil {
			t.Fatal(err)
		}
	}
	r.Events([]firewall.Event{block("192.0.2.1", 3)})
	rows := r.rows("ip_block.log", 3)
	if got, want := column(rows, 16), []string{"Old_v4", "Old_v4", "New_v4"}; !slices.Equal(got, want) {
		t.Errorf("feeds %q, want %q", got, want)
	}
	if got := column(rows, 15)[2]; got != "192.0.2.0/24" {
		t.Errorf("entry %q, want 192.0.2.0/24", got)
	}
}

// The digest is of the feeds' lists only: an Update that moves an address to another country's list leaves it as it was.
func TestTheEventsAfterAnUpdateNameTheCountryOfTheListsItLeft(t *testing.T) {
	r := start(t, func(r *rig, _ *Config) { writeLists(t, r.dir, map[string][]string{"cc/DE_v4.txt": {"192.0.2.0/24"}}) })
	europe := block("192.0.2.1", 1)
	europe.Rule.List = "pfB_Europe_v4"
	r.Events([]firewall.Event{europe})
	r.rows("ip_block.log", 1)
	writeLists(t, r.dir, map[string][]string{"cc/DE_v4.txt": nil, "cc/FR_v4.txt": {"192.0.2.0/24"}})
	r.ListsChanged()
	europe.Source = netip.MustParseAddr("192.0.2.2")
	r.Events([]firewall.Event{europe})
	if got, want := column(r.rows("ip_block.log", 2), 16), []string{"DE_v4", "FR_v4"}; !slices.Equal(got, want) {
		t.Errorf("feeds %q, want %q", got, want)
	}
}

// A GeoIP database that an Update replaced answers for the next event.
func TestTheNextEventReadsTheGeoIPDatabaseThatIsThereNow(t *testing.T) {
	put := func(r *rig, from string) {
		b, err := os.ReadFile(from)
		if err == nil {
			err = os.WriteFile(filepath.Join(r.dir, "new"), b, 0o644)
		}
		if err == nil {
			err = os.Rename(filepath.Join(r.dir, "new"), filepath.Join(r.dir, "country.mmdb"))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	r := start(t, func(r *rig, c *Config) { c.CountryDB = filepath.Join(r.dir, "country.mmdb") })
	for i, from := range []string{"", asnDB, countryDB} {
		if from != "" {
			put(r, from)
		}
		r.Events([]firewall.Event{block("2.125.160.216", uint16(i))})
		r.rows("ip_block.log", i+1)
	}
	if got, want := column(r.lines("ip_block.log"), 13), []string{"Unk", "Unk", "GB"}; !slices.Equal(got, want) {
		t.Errorf("countries %q, want %q", got, want)
	}
	if len(r.said()) > 0 {
		t.Errorf("logged %q for a database that is not set up", r.said())
	}
}

// With the syslog toggle off no line is made or sent, and the logs are written all the same; the toggle counts at once.
func TestTheSyslogToggleStopsTheSyslogLinesAlone(t *testing.T) {
	r := start(t, nil)
	dnsbl := []string{dnsblRow, "2026-12-16 10:00:30", "a.example", "192.168.89.15", "Python", "DNSBL", "G", "a.example", "F", "+", "A", "UDP", "", ""}
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.DNSRow("the row, as pfB-DNS logs it", dnsbl)
	if rows := r.rows(unifiedLog, 2); !slices.Contains(rows, "the row, as pfB-DNS logs it") {
		t.Errorf("unified.log = %q", rows)
	}
	r.silent()
	r.on.Store(true)
	r.Events([]firewall.Event{block("192.0.2.1", 2)})
	if got := r.sent(); !strings.HasPrefix(got, "act=block ") || !strings.Contains(got, " dport=2 ") {
		t.Errorf("sent %q", got)
	}
	r.DNSRow("", dnsbl)
	if got := r.sent(); !strings.HasPrefix(got, "act=dnsbl qname=a.example ") || strings.Contains(got, "policy=") {
		t.Errorf("sent %q", got)
	}
	r.DNSRow("", append(dnsbl, "p1"))
	if got := r.sent(); !strings.HasSuffix(strings.TrimSpace(got), " policy=p1") {
		t.Errorf("sent %q", got)
	}
	r.on.Store(false)
	r.Events([]firewall.Event{block("192.0.2.1", 3)})
	r.rows("ip_block.log", 3)
	r.silent()
}

// A name that is slow to come holds its own event alone; a repeat of it waits with it, and is marked as its duplicate.
func TestASlowNameHoldsNoOtherEvent(t *testing.T) {
	answer := make(chan struct{})
	r := start(t, func(r *rig, c *Config) {
		r.settings.Store(&Settings{RDNS: true})
		c.LookupAddr = func(_ context.Context, addr string) ([]string, error) {
			if addr == "192.0.2.1" {
				<-answer
				return []string{"slow.example."}, nil
			}
			return []string{"fast.example."}, nil
		}
	})
	r.Events([]firewall.Event{block("192.0.2.1", 1), block("192.0.2.1", 1), block("192.0.2.2", 1)})
	if got := column(r.rows("ip_block.log", 1), 17); !slices.Equal(got, []string{"fast.example"}) {
		t.Errorf("names %q while one is slow, want the fast one's", got)
	}
	close(answer)
	rows := r.rows("ip_block.log", 3)
	if got, want := column(rows, 17), []string{"fast.example", "slow.example", "slow.example"}; !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
	if !strings.HasSuffix(rows[1], ",+") || !strings.HasSuffix(rows[2], ",-") || len(r.lines(unifiedLog)) != 2 {
		t.Errorf("rows %q, unified %q: want the repeat marked, and once in the unified log", rows, r.lines(unifiedLog))
	}
}

// Events that come faster than their names: the lookups that run are bounded, and an event past the bound goes without a name.
func TestAFloodOfAddressesIsLookedUpWithinBounds(t *testing.T) {
	answer := make(chan struct{})
	var asked atomic.Int32
	r := start(t, func(r *rig, c *Config) {
		r.settings.Store(&Settings{RDNS: true})
		c.LookupAddr = func(context.Context, string) ([]string, error) {
			asked.Add(1)
			<-answer
			return []string{"a.example."}, nil
		}
	})
	const past = 50
	var flood []firewall.Event
	for i := range maxLookups + past {
		flood = append(flood, block(fmt.Sprintf("192.0.2.%d", i), 1))
	}
	r.Events(flood)
	if got := r.rows("ip_block.log", past); len(got) != past {
		t.Errorf("%d rows while no name came, want the %d past the bound", len(got), past)
	}
	close(answer)
	rows := r.rows("ip_block.log", len(flood))
	if n := asked.Load(); n != maxLookups {
		t.Errorf("%d lookups, want %d", n, maxLookups)
	}
	if names := column(rows, 17); slices.Contains(names[past:], unknown) || names[0] != unknown {
		t.Errorf("names %q", names)
	}
}

// A name is kept for a day and one nobody could be asked for a few minutes; the names kept are bounded.
func TestNamesAreKeptForATime(t *testing.T) {
	asked := 0
	var err error
	n := newNames(func(context.Context, string) ([]string, error) { asked++; return nil, err }, t.Logf)
	addr, now := netip.MustParseAddr("192.0.2.1"), time.Now()
	ask := func(addr netip.Addr, now time.Time) bool { // whether it was looked up
		if _, ok := n.name(t.Context(), addr, arrival{}, now); ok {
			return false
		}
		if _, waited := n.answer(<-n.answers, now); len(waited) != 1 {
			t.Errorf("%d events waited, want 1", len(waited))
		}
		return true
	}
	err = &net.DNSError{Err: "no such host", IsNotFound: true}
	for _, c := range []struct {
		after time.Duration
		want  bool
	}{{0, true}, {nameTTL - 1, false}, {nameTTL, true}} {
		if got := ask(addr, now.Add(c.after)); got != c.want {
			t.Errorf("looked up %v after the first: %t, want %t", c.after, got, c.want)
		}
	}
	err = &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	addr = netip.MustParseAddr("192.0.2.2")
	if !ask(addr, now) || ask(addr, now.Add(failedTTL-1)) || !ask(addr, now.Add(failedTTL)) {
		t.Error("a name nobody answered for is not asked for again after failedTTL")
	}
	for i := range maxNames + 1 {
		ask(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), now)
	}
	if len(n.kept) > maxNames || n.events != 0 || len(n.waiting) != 0 {
		t.Errorf("%d names kept, %d events and %d addresses wait", len(n.kept), n.events, len(n.waiting))
	}
}

// The queue is bounded: what comes past it is lost, and the log says how many.
func TestAFloodPastTheQueueIsCounted(t *testing.T) {
	r := start(t, func(r *rig, _ *Config) { r.unnamed = true }) // holds the writer
	r.Events(slices.Repeat([]firewall.Event{block("192.0.2.1", 1)}, maxQueued-1))
	r.Events(slices.Repeat([]firewall.Event{block("192.0.2.1", 1)}, 3))
	for range maxQueued + 1 {
		r.DNSRow("a row", []string{"DNS-reply"})
	}
	r.SetNames(platform.Firewall{})
	if got := len(r.rows("ip_block.log", maxQueued)); got != maxQueued {
		t.Errorf("%d rows, want %d", got, maxQueued)
	}
	if want := "3 security events came faster than they can be logged, and are lost"; !slices.Equal(r.said(), []string{want}) {
		t.Errorf("logged %q, want %q", r.said(), want)
	}
}

// Stop writes what is queued, an event whose name has not come without it.
func TestStopWritesWhatWaits(t *testing.T) {
	r := start(t, func(r *rig, c *Config) {
		r.settings.Store(&Settings{RDNS: true})
		c.LookupAddr = func(ctx context.Context, _ string) ([]string, error) { <-ctx.Done(); return nil, ctx.Err() }
	})
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.Events([]firewall.Event{block("192.0.2.2", 1)})
	r.Stop()
	if got := column(r.lines("ip_block.log"), 17); !slices.Equal(got, []string{unknown, unknown}) {
		t.Errorf("names %q, want two rows without one", got)
	}
}

// The first rows wait for the platform's names, and the next ones have those it gives later.
func TestTheRowsHaveThePlatformsNames(t *testing.T) {
	r := start(t, func(r *rig, _ *Config) { r.unnamed = true })
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.SetNames(platform.Firewall{Interfaces: map[string]string{"em0": "WAN"}, Clients: map[string]string{"192.168.89.2": "wan"}})
	r.rows("ip_block.log", 1)
	r.SetNames(platform.Firewall{Interfaces: map[string]string{"em1": "LAN"}})
	r.Events([]firewall.Event{block("192.0.2.1", 2)})
	rows := r.rows("ip_block.log", 2)
	if got := column(rows, 3); !slices.Equal(got, []string{"WAN", "em0"}) {
		t.Errorf("interfaces %q, want the name, then the device that has none", got)
	}
	if got := column(rows, 18); !slices.Equal(got, []string{"wan", unknown}) {
		t.Errorf("clients %q", got)
	}
}

// Whether an event repeats the one before it goes by when they came, not by when their names did.
func TestARepeatIsOfTheEventThatCameBeforeIt(t *testing.T) {
	answer := make(chan struct{})
	r := start(t, func(r *rig, c *Config) {
		r.settings.Store(&Settings{RDNS: true})
		c.LookupAddr = func(_ context.Context, addr string) ([]string, error) {
			if addr == "192.0.2.1" {
				<-answer
			}
			return []string{"."}, nil // no host's name
		}
	})
	slow, fast := block("192.0.2.1", 1), block("192.0.2.2", 1)
	r.Events([]firewall.Event{slow, fast, slow, slow})
	r.rows("ip_block.log", 1)
	close(answer)
	rows := r.rows("ip_block.log", 4)
	if got := column(rows, 22); !slices.Equal(got, []string{"+", "+", "+", "-"}) || len(r.lines(unifiedLog)) != 3 {
		t.Errorf("marks %q, unified %q: want the last alone as a repeat", got, r.lines(unifiedLog))
	}
	if got := column(rows, 17); !slices.Equal(got, []string{unknown, unknown, unknown, unknown}) {
		t.Errorf("names %q", got)
	}
}

// Alerts counts a repeat for the row above it (#4725): one whose event's row is not the last any more gets a row of its own.
func TestARepeatThatDoesNotFollowItsEventIsARowOfItsOwn(t *testing.T) {
	answer := make(chan struct{})
	r := start(t, func(r *rig, c *Config) {
		r.settings.Store(&Settings{RDNS: true})
		c.LookupAddr = func(_ context.Context, addr string) ([]string, error) {
			if addr == "192.0.2.1" {
				<-answer
			}
			return []string{"."}, nil
		}
	})
	slow, fast := block("192.0.2.1", 1), block("192.0.2.2", 1)
	r.Events([]firewall.Event{slow, fast})
	r.rows("ip_block.log", 1)
	close(answer)
	r.rows("ip_block.log", 2)
	again := fast
	again.Time = fast.Time.Add(time.Second)
	repeat := again
	repeat.Time = again.Time.Add(time.Minute)
	r.Events([]firewall.Event{again, repeat})
	rows := r.rows("ip_block.log", 4)
	if got := column(rows, 22); !slices.Equal(got, []string{"+", "+", "+", "-"}) || len(r.lines(unifiedLog)) != 3 {
		t.Errorf("marks %q, unified %q: want the first repeat to be a row of its own", got, r.lines(unifiedLog))
	}
	if got := column(rows, 0)[2:]; !slices.Equal(got, []string{again.Time.Format(time.DateTime), repeat.Time.Format(time.DateTime)}) {
		t.Errorf("times %q: want each row to have its own packet's time", got)
	}
}

// Nothing is appended to the logs while Hold's work rewrites them, and what came meanwhile is there afterwards.
func TestNothingIsAppendedWhileTheLogsAreHeld(t *testing.T) {
	r := start(t, nil)
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.rows("ip_block.log", 1)
	if err := r.Hold(func() error {
		r.Events([]firewall.Event{block("192.0.2.1", 2)})
		r.eventually("the event is not taken", func() bool { r.Log.mu.Lock(); defer r.Log.mu.Unlock(); return len(r.Log.events) == 0 })
		time.Sleep(20 * time.Millisecond) // an absence: a writer that did not wait has long appended by then
		if got := r.lines("ip_block.log"); len(got) != 1 {
			t.Errorf("%q appended while the logs are held", got[1:])
		}
		return os.Remove(filepath.Join(r.dir, "ip_block.log"))
	}); err != nil {
		t.Fatal(err)
	}
	if got := column(r.rows("ip_block.log", 1), 11); !slices.Equal(got, []string{"2"}) {
		t.Errorf("rows for the ports %q, want the event that came while they were held", got)
	}
}

// A log folder that is missing loses rows, so it is said; a database that is missing is not.
func TestAMissingLogFolderIsSaid(t *testing.T) {
	r := start(t, func(r *rig, c *Config) { c.LogDir = filepath.Join(r.dir, "none") })
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.eventually("nothing is logged", func() bool { return len(r.said()) == 2 })
	r.Stop()
	if got := r.said(); !strings.Contains(strings.Join(got, " "), "ip_block.log") || len(got) != 2 {
		t.Errorf("logged %q, want the two logs that cannot be written", got)
	}
}

// Text from outside stays in its column and on its line, and is safe in HTML.
func TestTextFromOutsideStaysInItsColumn(t *testing.T) {
	for in, want := range map[string]string{
		"plain name": "plain name", "a, b": `"a, b"`, `say "x"`: `"say ""x"""`, "two\r\nlines\n": "two lines ",
	} {
		if got := csvField(in); got != want {
			t.Errorf("csvField(%q) = %q, want %q", in, got, want)
		}
	}
	blob := asText(" ASN:  AS1 | domain:  a.example | name:  <b>Smith & Son's</b> |")
	if want := "|ASN:  AS1 | domain:  a.example | name:  &lt;b&gt;Smith &amp; Son&#039;s&lt;/b&gt; |"; blob != want {
		t.Errorf("asText = %q, want %q", blob, want)
	}
	if n, d, o := asColumns(blob); n != "AS1" || d != "a.example" || o != `"&lt;b&gt;Smith &amp; Son&#039;s&lt;/b&gt;"` {
		t.Errorf("asColumns = %q, %q, %q", n, d, o)
	}
}

// A log that cannot be written is said once, and its rows are written again once it can be.
func TestALogThatCannotBeWrittenIsSaidOnce(t *testing.T) {
	r := start(t, func(r *rig, _ *Config) {
		if err := os.Mkdir(filepath.Join(r.dir, "ip_block.log"), 0o755); err != nil {
			t.Fatal(err)
		}
	})
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.rows(unifiedLog, 1)
	r.Events([]firewall.Event{block("192.0.2.1", 2)})
	r.rows(unifiedLog, 2)
	if err := r.Hold(func() error { return os.Remove(filepath.Join(r.dir, "ip_block.log")) }); err != nil {
		t.Fatal(err)
	}
	r.Events([]firewall.Event{block("192.0.2.1", 3)})
	r.rows("ip_block.log", 1)
	r.Stop()
	if len(r.said()) != 1 || !strings.Contains(r.said()[0], "ip_block.log") {
		t.Errorf("logged %q, want the log that cannot be written, once", r.said())
	}
}

// A repeat counts for the row above it, so it gets a row of its own once that row is not in the log: the log was cleared, or could not be
// written (#4725).
func TestARepeatOfARowThatIsNotThereIsARowOfItsOwn(t *testing.T) {
	for name, lose := range map[string]func(*rig){
		"cleared": func(r *rig) {
			r.Events([]firewall.Event{block("192.0.2.1", 1)})
			r.rows("ip_block.log", 1)
			if err := r.Hold(func() error { return os.Truncate(filepath.Join(r.dir, "ip_block.log"), 0) }); err != nil {
				r.t.Fatal(err)
			}
			r.Cleared()
		},
		"not written": func(r *rig) {
			if err := os.Mkdir(filepath.Join(r.dir, "ip_block.log"), 0o755); err != nil {
				r.t.Fatal(err)
			}
			r.Events([]firewall.Event{block("192.0.2.1", 1)})
			r.rows(unifiedLog, 1)
			if err := r.Hold(func() error { return os.Remove(filepath.Join(r.dir, "ip_block.log")) }); err != nil {
				r.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := start(t, nil)
			lose(r)
			r.Events([]firewall.Event{block("192.0.2.1", 1), block("192.0.2.1", 1)})
			rows := r.rows("ip_block.log", 2)
			r.Stop() // the two logs are appended to in any order
			if got := column(rows, 22); !slices.Equal(got, []string{"+", "-"}) || len(r.lines(unifiedLog)) != 2 {
				t.Errorf("marks %q, unified %q: want the first repeat to be a row of its own in both logs", got, r.lines(unifiedLog))
			}
		})
	}
}

// The pages' checks and the writer read one index of the lists (#4725), while Updates publish new ones; -race sees them apart.
func TestRowsAreCheckedWhileEventsAreWritten(t *testing.T) {
	r := start(t, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			r.ListsChanged()
			r.Check(Logged{Action: firewall.Block, List: "pfB_X_v4", Feed: "A_v4", Entry: "192.0.2.1", Address: netip.MustParseAddr("192.0.2.1")})
		}
	}()
	for n := range 50 {
		r.Events([]firewall.Event{block(fmt.Sprintf("192.0.2.%d", n+1), 1)})
	}
	<-done
	r.rows("ip_block.log", 50)
}
