package eventlog

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// replace puts a file with the content of from in name's place, as an Update does.
func replace(t *testing.T, name, from string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err == nil {
		err = os.WriteFile(name+".new", b, 0o644)
	}
	if err == nil {
		err = os.Rename(name+".new", name)
	}
	if err != nil {
		t.Error(err)
	}
}

// Issue #5161: the files are looked at once for the events that come together, not for each. So what is replaced while they are written
// counts from the next ones on, and one that is removed too.
func TestTheEventsThatComeTogetherAreOfTheSameFiles(t *testing.T) {
	const asHost = "192.0.2.7" // in asnDB alone
	const geoHost = "2.125.160.216"
	var country, asn, digest string
	written := make(chan int, 1) // the events of the batch under way whose rows were made
	written <- 0
	var change func()
	r := start(t, func(r *rig, c *Config) {
		country, asn, digest = filepath.Join(r.dir, "country.mmdb"), filepath.Join(r.dir, "asn.mmdb"), filepath.Join(r.dir, "lists.digest")
		replace(t, country, countryDB)
		replace(t, asn, asnDB)
		replace(t, digest, asnDB)
		c.CountryDB, c.ASNDB = country, asn
		writeLists(t, r.dir, map[string][]string{"deny/Old_v4.txt": {geoHost, asHost}})
		r.settings.Store(&Settings{ASN: true})
		c.Zone = func() *time.Location { // each row asks for it, once all else of it is known
			n := <-written
			if n == 1 {
				change()
			}
			written <- n + 1
			return time.UTC
		}
	})
	port := uint16(0)
	batch := func(total int, then func()) (feeds, countries, as []string) {
		t.Helper()
		<-written
		change = then
		written <- 0
		var events []firewall.Event
		for _, host := range []string{geoHost, asHost, geoHost, asHost} {
			port++
			events = append(events, block(host, port))
		}
		r.Events(events)
		rows := r.rows("ip_block.log", total)[total-4:]
		return column(rows, 16), column(rows, 13), column(rows, 19)
	}
	want := func(when string, got, want []string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	feeds, countries, as := batch(4, func() {
		writeLists(t, r.dir, map[string][]string{"deny/Old_v4.txt": nil, "deny/New_v4.txt": {geoHost, asHost}})
		replace(t, digest, countryDB)
		replace(t, country, asnDB) // knows no country
		replace(t, asn, countryDB) // knows no AS
	})
	want("feeds while the lists are replaced", feeds, []string{"Old_v4", "Old_v4", "Old_v4", "Old_v4"})
	want("countries while the database is replaced", countries, []string{"GB", "Unk", "GB", "Unk"})
	want("AS while the database is replaced", as, []string{"Unknown", "AS64500", "Unknown", "AS64500"})

	feeds, countries, as = batch(8, func() {})
	want("feeds of the new lists", feeds, []string{"New_v4", "New_v4", "New_v4", "New_v4"})
	want("countries of the new database", countries, []string{"Unk", "Unk", "Unk", "Unk"})
	want("AS of the new database", as, []string{"Unknown", "Unknown", "Unknown", "Unknown"})

	replace(t, country, countryDB)
	replace(t, asn, asnDB)
	_, countries, as = batch(12, func() {
		for _, name := range []string{country, asn} {
			if err := os.Remove(name); err != nil {
				t.Error(err)
			}
		}
	})
	want("countries while the database is removed", countries, []string{"GB", "Unk", "GB", "Unk"})
	want("AS while the database is removed", as, []string{"Unknown", "AS64500", "Unknown", "AS64500"})
	_, countries, as = batch(16, func() {})
	want("countries without a database", countries, []string{"Unk", "Unk", "Unk", "Unk"})
	want("AS without a database", as, []string{"Unknown", "Unknown", "Unknown", "Unknown"})

	replace(t, country, countryDB)
	replace(t, asn, asnDB)
	_, countries, as = batch(20, func() {})
	want("countries of the database that is back", countries, []string{"GB", "Unk", "GB", "Unk"})
	want("AS of the database that is back", as, []string{"Unknown", "AS64500", "Unknown", "AS64500"})
	if len(r.said()) > 0 {
		t.Errorf("logged %q", r.said())
	}
}
