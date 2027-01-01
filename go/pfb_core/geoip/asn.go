package geoip

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/oschwald/maxminddb-golang/v2"
)

// EachASNetwork calls each for every network with an AS in the ASN database db (asn.mmdb, of IPinfo or IP2Location), IPv4 before IPv6 and in
// address order, with that AS ("AS64500") and its name, "" when the database has none. IPinfo Lite splits the networks of an AS by country:
// those that are one together are one here. The error is a database that cannot be read whole: each was then called for a part of the
// networks, or for none.
func EachASNetwork(db string, each func(asn, name string, network netip.Prefix)) error {
	if info, err := os.Stat(db); err != nil {
		return err
	} else if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	reader, err := maxminddb.Open(db)
	if err != nil {
		return err
	}
	defer reader.Close()
	type record struct {
		ASN      string `maxminddb:"asn"`
		Name     string `maxminddb:"name"`
		LiteName string `maxminddb:"as_name"`      // IPinfo Lite's; the legacy asn.mmdb, which an earlier version downloaded, has name
		Country  string `maxminddb:"country_code"` // IPinfo Lite's alone: no other source splits the networks of an AS by it
		ip2locationAS
	}
	var of record           // the AS of open
	var open []netip.Prefix // the networks before this one that it can still complete
	done := func(networks ...netip.Prefix) {
		for _, network := range networks {
			each(of.ASN, of.Name, network)
		}
	}
	seen := map[uintptr]record{} // networks share records: each is decoded once
	n := 0
	for res := range reader.Networks() {
		if n++; n > maxNetworks(reader) {
			return errors.New("the database has too many networks for its size")
		}
		if err := res.Err(); err != nil { // a damaged tree: such a result has offset 0, which is a record's too
			return err
		}
		rec, ok := seen[res.Offset()]
		if !ok {
			if err := res.Decode(&rec); err != nil {
				return err
			}
			if rec.Number != 0 {
				rec.ASN, rec.Name = rec.values()
			}
			rec.Name = cmp.Or(rec.Name, rec.LiteName)
			seen[res.Offset()] = rec
		}
		if rec.ASN != of.ASN || rec.Country == "" {
			done(open...)
			of, open = rec, open[:0]
		}
		of.Name = cmp.Or(of.Name, rec.Name)
		if rec.ASN != "" {
			open = join(open, res.Prefix(), done)
		}
	}
	done(open...)
	return nil
}

// The networks read of any database, and those read for each of its nodes: far above any real one. The library has the same
// numbers, for the nodes it visits.
const (
	minNetworkLimit = 1 << 20
	networksPerNode = 128
)

// maxNetworks is how many networks of a database are read. In a crafted one, nodes that share their subtrees give a file of about
// 1 KB more networks than can ever be read (#6750).
func maxNetworks(r *maxminddb.Reader) int {
	return max(minNetworkLimit, networksPerNode*int(r.Metadata.NodeCount))
}

// ip2locationAS is a record of IP2Location's ASN database, whose fields are GeoLite2's.
type ip2locationAS struct {
	Number uint32 `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"` // "-": not known
}

// values are the AS and its name as IPinfo writes them.
func (r ip2locationAS) values() (asn, name string) {
	if r.Org == "-" {
		r.Org = ""
	}
	return fmt.Sprintf("AS%d", r.Number), r.Org
}

// ASNTable writes pfblockerng_asn.txt, the AS choices the IP page's ASN field offers: one "AS<number> [ <name> ]" line per AS number.
type ASNTable struct {
	Table  string    // pfblockerng_asn.txt ($pathasntable); "": the database is only read, to know whether it is whole
	Now    time.Time // the time of the log lines
	Log    io.Writer // the Extras log
	ErrLog io.Writer // the error log: says why the table was not updated
}

// Run makes the table of the ASN database db and publishes it whole: a new file of mode 0644, renamed over the path. False leaves the
// previous table in place: the database cannot be read or names no AS, the table cannot be written, or ctx has ended. The lines are in the
// order of the AS numbers. An AS has the first name that the database gives it, less its quotes, as release/4.0's asn_table had it.
func (a ASNTable) Run(ctx context.Context, db string) bool {
	names := map[uint64]string{}
	err := EachASNetwork(db, func(asn, name string, _ netip.Prefix) {
		digits, as := strings.CutPrefix(asn, "AS")
		number, err := strconv.ParseUint(digits, 10, 32)
		if as && err == nil && names[number] == "" {
			names[number] = name
		}
	})
	if err != nil || len(names) == 0 {
		a.notUpdated(db + " could not be read as an ASN database")
		return false
	}
	if a.Table == "" {
		return ctx.Err() == nil
	}
	var out bytes.Buffer
	for _, number := range slices.Sorted(maps.Keys(names)) {
		fmt.Fprintf(&out, "AS%d [ %s ]\n", number, strings.Map(func(r rune) rune {
			switch {
			case r == '"':
				return -1
			case unicode.IsControl(r):
				return ' '
			}
			return r
		}, names[number]))
	}
	if err := a.publish(ctx, out.Bytes()); err != nil {
		if ctx.Err() == nil {
			a.notUpdated("it could not be written")
		}
		return false
	}
	if a.Log != nil {
		io.WriteString(a.Log, "ASN Lookup Table has been updated [ "+a.Now.Format(time.DateTime)+" ]\n")
	}
	return true
}

func (a ASNTable) notUpdated(why string) {
	if a.ErrLog != nil {
		io.WriteString(a.ErrLog, "ASN Lookup Table not updated, "+why+" [ "+a.Now.Format(time.DateTime)+" ]\n")
	}
}

// publish writes the table beside the live one and renames it over it.
func (a ASNTable) publish(ctx context.Context, body []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(a.Table), "."+filepath.Base(a.Table)+".*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(body)
	err = errors.Join(werr, tmp.Chmod(0o644), tmp.Sync(), tmp.Close(), ctx.Err())
	if err == nil {
		err = rename(tmp.Name(), a.Table)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}
