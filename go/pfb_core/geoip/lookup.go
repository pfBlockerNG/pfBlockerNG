package geoip

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Country is what `mmdblookup -f <db> -i <ip> country iso_code` prints (#4322): the ISO code of the
// country the database holds for ip, "" when ip is not an address, the database holds no record for it, or the record
// has no country code. The error is a database that cannot be read or looked up in.
func Country(db, ip string) (string, error) {
	d := Database{Path: db}
	defer d.Close()
	return d.Country(ip)
}

// Country is the package's Country, in d.
func (d *Database) Country(ip string) (string, error) {
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	err := d.lookup(ip, &rec)
	return rec.Country.ISOCode, err
}

// ASN ports the former `pfblockerng.sh iptoasn` (#4322): the record the ASN database (IPinfo's asn.mmdb) holds for ip,
// flattened as that function's mmdblookup pipeline printed it, the ASN blob of docs/misc/alerts-reports-pipeline.md:
//
//	"  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |"
//
// one " <key>:  <value> |" per key in key order (" <key>:  |" for an empty value), the key asn written " ASN", each
// value without the characters "{}, its runs of white space made one space. "" when ip is not an address or the database holds
// no record for it. The error is a database that cannot be read or looked up in.
func ASN(db, ip string) (string, error) {
	d := Database{Path: db}
	defer d.Close()
	return d.ASN(ip)
}

// ASN is the package's ASN, in d.
func (d *Database) ASN(ip string) (string, error) {
	var rec map[string]any
	if err := d.lookup(ip, &rec); err != nil {
		return "", err
	}
	var blob strings.Builder
	for _, key := range slices.Sorted(maps.Keys(rec)) {
		label := key
		if key == "asn" {
			label = " ASN"
		}
		value := strings.Map(func(r rune) rune {
			if strings.ContainsRune(`"{},`, r) {
				return -1
			}
			return r
		}, fmt.Sprint(rec[key]))
		if value = strings.Join(strings.Fields(value), " "); value != "" {
			value += " "
		}
		fmt.Fprintf(&blob, " %s:  %s|", label, value)
	}
	return blob.String(), nil
}

// Database is a database that stays open between lookups, for a caller with many: each lookup is in the file that Path named at the last
// Refresh, or at the first lookup. It is for one goroutine.
type Database struct {
	Path string

	reader *maxminddb.Reader // nil: none is open
	file   os.FileInfo       // the file it was opened from
}

// Close closes the database; a later lookup opens it again.
func (d *Database) Close() {
	if d.reader != nil {
		_ = d.reader.Close()
		d.reader = nil
	}
}

// Refresh opens the file Path names now, when it is not the one that is open: changed. With an error none is open.
func (d *Database) Refresh() (changed bool, err error) {
	now, err := os.Stat(d.Path)
	if err != nil {
		d.Close()
		return true, err
	}
	if d.reader != nil && os.SameFile(now, d.file) && now.ModTime().Equal(d.file.ModTime()) && now.Size() == d.file.Size() {
		return false, nil
	}
	d.Close()
	if d.reader, err = maxminddb.Open(d.Path); err != nil {
		d.reader = nil
		return true, err
	}
	d.file = now
	return true, nil
}

// lookup decodes the record the database holds for ip into rec, leaving rec alone when ip is not an address or it holds none.
func (d *Database) lookup(ip string, rec any) error {
	if d.reader == nil {
		if _, err := d.Refresh(); err != nil {
			return err
		}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	return d.reader.Lookup(addr).Decode(rec)
}
