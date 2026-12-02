package geoip

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Country ports the filterlog daemon's `mmdblookup -f <db> -i <ip> country iso_code` (#4322): the ISO code of the
// country the database holds for ip, "" when ip is not an address, the database holds no record for it, or the record
// has no country code. The error is a database that cannot be read.
func Country(db, ip string) (string, error) {
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	err := lookup(db, ip, &rec)
	return rec.Country.ISOCode, err
}

// ASN ports the former `pfblockerng.sh iptoasn` (#4322): the record the ASN database (IPinfo's asn.mmdb) holds for ip,
// flattened as that function's mmdblookup pipeline printed it, the ASN blob of docs/misc/alerts-reports-pipeline.md:
//
//	"  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |"
//
// one " <key>:  <value> |" per key in key order, the key asn written " ASN", each value without the characters "{},
// and anything from a "<" on, its runs of white space made one space. "" when ip is not an address or the database holds
// no record for it. The error is a database that cannot be read.
func ASN(db, ip string) (string, error) {
	var rec map[string]any
	if err := lookup(db, ip, &rec); err != nil {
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
		value, _, _ = strings.Cut(value, "<")
		fmt.Fprintf(&blob, " %s:  %s |", label, strings.Join(strings.Fields(value), " "))
	}
	return blob.String(), nil
}

// lookup decodes the record db holds for ip into rec, leaving rec alone when ip is not an address or db holds none.
func lookup(db, ip string, rec any) error {
	reader, err := maxminddb.Open(db)
	if err != nil {
		return err
	}
	defer reader.Close()
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	return reader.Lookup(addr).Decode(rec)
}
