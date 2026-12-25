package eventlog

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// counted are answers whose lookups are counted.
func counted(path string) (a *answers, asked *int) {
	asked = new(int)
	return &answers{db: geoip.Database{Path: path}, ask: func(db *geoip.Database, addr string) (string, error) {
		*asked++
		return db.Country(addr)
	}}, asked
}

// Issue #5161: a database is asked once for an address, also for one it has no record for, until its file is another one or it is closed.
func TestAnAnswerIsKeptUntilTheDatabaseChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "country.mmdb")
	a, asked := counted(path)
	defer a.close()
	listed, none := netip.MustParseAddr("2.125.160.216"), netip.MustParseAddr("192.0.2.7")
	expect := func(when, want string, lookups int) {
		t.Helper()
		*asked = 0
		for range 3 {
			a.refresh()
			if got, err := a.of(listed); got != want || err != nil {
				t.Errorf("%s: %q, %v; want %q", when, got, err, want)
			}
			if got, err := a.of(none); got != "" || err != nil {
				t.Errorf("%s: %q, %v for an address without a record", when, got, err)
			}
		}
		if *asked != lookups {
			t.Errorf("%s: %d lookups, want %d", when, *asked, lookups)
		}
	}
	replace(t, path, countryDB)
	expect("the first", "GB", 2)
	expect("the same", "GB", 0)
	replace(t, path, asnDB)
	expect("another one", "", 2)
	a.close()
	expect("closed and opened again", "", 2)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a.refresh()
	*asked = 0
	if got, err := a.of(listed); !errors.Is(err, os.ErrNotExist) || got != "" || *asked != 0 {
		t.Errorf("removed: %q, %v after %d lookups, want the error that it is not there without one", got, err, *asked)
	}
}

// A lookup that fails is tried again for the next event, and what it found before it failed is used, as it was before answers were kept.
func TestAFailedLookupIsNotKept(t *testing.T) {
	fail := errors.New("a damaged record")
	a, _ := counted(countryDB)
	defer a.close()
	a.refresh()
	if _, err := a.of(netip.MustParseAddr("192.0.2.7")); err != nil || len(a.kept) != 1 {
		t.Fatalf("%d answers kept, %v; want that of an address before the damaged one", len(a.kept), err)
	}
	a.ask = func(*geoip.Database, string) (string, error) { return "half", fail }
	addr := netip.MustParseAddr("2.125.160.216")
	if got, err := a.of(addr); got != "half" || !errors.Is(err, fail) {
		t.Errorf("%q, %v; want half and the lookup's error", got, err)
	}
	a.ask = (*geoip.Database).Country
	if got, err := a.of(addr); got != "GB" || err != nil {
		t.Errorf("%q, %v; want GB", got, err)
	}
}

// A flood of addresses keeps no more than maxAnswers.
func TestTheKeptAnswersAreBounded(t *testing.T) {
	a, asked := counted(countryDB)
	defer a.close()
	a.refresh()
	for i := range 3 * maxAnswers {
		if _, err := a.of(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})); err != nil {
			t.Fatal(err)
		}
		if len(a.kept) > maxAnswers {
			t.Fatalf("%d answers kept after %d addresses, want at most %d", len(a.kept), i+1, maxAnswers)
		}
	}
	if *asked != 3*maxAnswers {
		t.Errorf("%d lookups for %d addresses", *asked, 3*maxAnswers)
	}
}

// The AS's switch counts for the next events, and a database that was replaced while it was off is the one they are looked up in.
func TestTheASNSwitchCountsForTheNextEvents(t *testing.T) {
	var asn string
	r := start(t, func(r *rig, c *Config) {
		asn = filepath.Join(r.dir, "asn.mmdb")
		replace(t, asn, countryDB) // knows no AS
		c.ASNDB = asn
	})
	var want []string
	for i, step := range []struct {
		on     bool
		put    string
		expect string
	}{{false, "", asnOff}, {true, "", unknown}, {false, asnDB, asnOff}, {true, "", "AS64500"}, {false, "", asnOff}} {
		if step.put != "" {
			replace(t, asn, step.put)
		}
		r.settings.Store(&Settings{ASN: step.on})
		r.Events([]firewall.Event{block("192.0.2.7", uint16(i))})
		want = append(want, step.expect)
		if got := column(r.rows("ip_block.log", i+1), 19); !slices.Equal(got, want) {
			t.Fatalf("AS %q, want %q", got, want)
		}
	}
}

// An event that waited for its host's name gets the feed and the country of the files that are there when the name comes.
func TestAnEventThatWaitedForANameIsOfTheFilesOfThatTime(t *testing.T) {
	answer := make(chan struct{})
	var country string
	r := start(t, func(r *rig, c *Config) {
		country = filepath.Join(r.dir, "country.mmdb")
		replace(t, country, asnDB) // knows no country
		c.CountryDB = country
		writeLists(t, r.dir, map[string][]string{"deny/Old_v4.txt": {"2.125.160.216", "192.0.2.2"}})
		r.settings.Store(&Settings{RDNS: true})
		c.LookupAddr = func(_ context.Context, addr string) ([]string, error) {
			if addr != "192.0.2.2" {
				<-answer
			}
			return []string{"a.example."}, nil
		}
	})
	r.Events([]firewall.Event{block("2.125.160.216", 1), block("192.0.2.2", 1)})
	if got := column(r.rows("ip_block.log", 1), 16); !slices.Equal(got, []string{"Old_v4"}) {
		t.Errorf("feeds %q before the change, want [Old_v4]", got)
	}
	writeLists(t, r.dir, map[string][]string{"deny/Old_v4.txt": nil, "deny/New_v4.txt": {"2.125.160.216"}})
	replace(t, country, countryDB)
	r.ListsChanged()
	close(answer)
	rows := r.rows("ip_block.log", 2)
	if feeds, countries := column(rows, 16), column(rows, 13); feeds[1] != "New_v4" || countries[1] != "GB" {
		t.Errorf("feed %q and country %q, want New_v4 and GB", feeds[1], countries[1])
	}
}

// While the AS's lookup is off, neither its database nor its answers take memory.
func TestTheASNDatabaseIsClosedWhileItsLookupIsOff(t *testing.T) {
	on := true
	asn, asked := counted(asnDB)
	l := &Log{Config: Config{Settings: func() Settings { return Settings{ASN: on} }}, asn: *asn}
	defer l.asn.close()
	ask := func() {
		if _, err := l.asn.of(netip.MustParseAddr("192.0.2.7")); err != nil {
			t.Error(err)
		}
	}
	l.look()
	ask()
	l.look()
	ask()
	if *asked != 1 || len(l.asn.kept) != 1 {
		t.Fatalf("%d lookups and %d answers kept while it is on, want 1 and 1", *asked, len(l.asn.kept))
	}
	on = false
	l.look()
	if len(l.asn.kept) != 0 {
		t.Errorf("%d answers kept while it is off", len(l.asn.kept))
	}
}

// An event that still waits for a name at Stop gets its row from the files and settings that are there then.
func TestStopWritesWhatWaitsByTheFilesOfThatTime(t *testing.T) {
	asked, never := make(chan struct{}, 1), make(chan struct{})
	t.Cleanup(func() { close(never) })
	var country string
	r := start(t, func(r *rig, c *Config) {
		country = filepath.Join(r.dir, "country.mmdb")
		replace(t, country, asnDB) // knows no country
		c.CountryDB = country
		r.settings.Store(&Settings{RDNS: true})
		c.LookupAddr = func(context.Context, string) ([]string, error) {
			asked <- struct{}{}
			<-never // no answer, not even its timeout's, can write the row before Stop does
			return nil, nil
		}
	})
	r.Events([]firewall.Event{block("2.125.160.216", 1)})
	<-asked // the event was taken, and waits
	replace(t, country, countryDB)
	r.settings.Store(&Settings{RDNS: true, ASN: true})
	r.Stop()
	rows := r.lines("ip_block.log")
	if got := column(rows, 13); !slices.Equal(got, []string{"GB"}) {
		t.Errorf("countries %q, want GB of the new database", got)
	}
	if got := column(rows, 19); !slices.Equal(got, []string{unknown}) {
		t.Errorf("AS %q, want %q: its lookup is on now", got, unknown)
	}
}

// An event repeats the one before it when all of rule, action, addresses and destination port are the same, whatever else differs. Without
// ports, the second of the firewall's words on the packet stands in for the destination port, as in the rows' columns.
func TestARepeatHasTheSameRuleActionAddressesAndPort(t *testing.T) {
	for _, c := range []struct {
		what   string
		change func(*firewall.Event)
		want   bool
	}{
		{"nothing", func(*firewall.Event) {}, true},
		{"time, interface and source port", func(e *firewall.Event) {
			e.Time, e.Interface, e.Ports = e.Time.Add(time.Second), "em1", &firewall.Ports{Source: 2, Destination: 53}
		}, true},
		{"rule", func(e *firewall.Event) { e.Rule.ID = "1770000002" }, false},
		{"action", func(e *firewall.Event) { e.Action = firewall.Permit }, false},
		{"source", func(e *firewall.Event) { e.Source = netip.MustParseAddr("192.0.2.2") }, false},
		{"destination", func(e *firewall.Event) { e.Destination = netip.MustParseAddr("192.168.89.3") }, false},
		{"destination port", func(e *firewall.Event) { e.Ports = &firewall.Ports{Source: 1, Destination: 54} }, false},
		{"no ports, but words of which the second is the port", func(e *firewall.Event) { e.Ports, e.Detail = nil, []string{"1", "53"} }, true},
		{"no ports, and another second word", func(e *firewall.Event) { e.Ports, e.Detail = nil, []string{"1", "77"} }, false},
	} {
		before, e := block("192.0.2.1", 53), block("192.0.2.1", 53)
		c.change(&e)
		if got := repeats(&e, &before); got != c.want {
			t.Errorf("another %s: a repeat %t, want %t", c.what, got, c.want)
		}
	}
}

// An IPv4 address and the same one written as IPv6 are two addresses.
func TestTheAnswersOfAMappedAddressAreItsOwn(t *testing.T) {
	a, _ := counted(asnDB)
	defer a.close()
	a.ask = func(_ *geoip.Database, addr string) (string, error) { return "of " + addr, nil }
	a.refresh()
	for range 2 {
		for _, addr := range []string{"192.0.2.7", "::ffff:192.0.2.7"} {
			if got, err := a.of(netip.MustParseAddr(addr)); got != "of "+addr || err != nil {
				t.Errorf("%q, %v for %s", got, err, addr)
			}
		}
	}
}

// Issue #5161: the lists too are those that are there when the events that came together are taken, also when the first of them names no
// feed, as CrowdSec's do.
func TestTheEventsThatComeTogetherAfterOneOfCrowdSecHaveTheSameLists(t *testing.T) {
	var change func()
	r := start(t, func(r *rig, c *Config) {
		writeLists(t, r.dir, map[string][]string{"deny/Old_v4.txt": {"192.0.2.1"}})
		zone := 0
		c.Zone = func() *time.Location { // each row asks for it, once all else of it is known
			if zone++; zone == 1 {
				change()
			}
			return time.UTC
		}
	})
	change = func() {
		writeLists(t, r.dir, map[string][]string{"deny/Old_v4.txt": nil, "deny/New_v4.txt": {"192.0.2.1"}})
		replace(t, filepath.Join(r.dir, "lists.digest"), asnDB)
	}
	crowdsec := block("192.0.2.9", 1)
	crowdsec.Rule.List = "crowdsec_v4"
	r.Events([]firewall.Event{crowdsec, block("192.0.2.1", 2)})
	if got := column(r.rows("ip_block.log", 2), 16); !slices.Equal(got, []string{crowdSec, "Old_v4"}) {
		t.Errorf("feeds %q, want [CrowdSec Old_v4]: the lists that were there when they were taken", got)
	}
}

// Issue #5744: a connection that pfB-ZTA would deny, or did, is of its rule and of no feed: no list holds the address, whichever has it too.
func TestAConnectionThatZTADeniesIsOfItsRule(t *testing.T) {
	for file, rule := range map[string]struct {
		id     string
		action firewall.Action
	}{"ip_match.log": {"177400701", firewall.Match}, "ip_block.log": {"177400702", firewall.Block}} {
		r := start(t, func(r *rig, _ *Config) {
			writeLists(t, r.dir, map[string][]string{"match/Watch_v4.txt": {"192.168.89.2"}, "deny/Bad_v4.txt": {"192.168.89.2"}})
		})
		e := block("192.0.2.1", 1)
		e.Action, e.Rule = rule.action, firewall.Rule{ID: rule.id, List: "pfb_zta", Side: firewall.Destination}
		r.Events([]firewall.Event{e})
		rows := r.rows(file, 1)
		if list, entry, feed := column(rows, 14), column(rows, 15), column(rows, 16); list[0] != "pfb_zta" || entry[0] != unknown || feed[0] != "pfB-ZTA" {
			t.Errorf("%s: rule %q, entry %q, feed %q; want pfb_zta, Unknown, pfB-ZTA", file, list, entry, feed)
		}
		if dir := column(rows, 12); dir[0] != "out" {
			t.Errorf("%s: the direction is %q; want out: the address is the destination", file, dir[0])
		}
	}
}
