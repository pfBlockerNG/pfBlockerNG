package geoip

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Country is the ISO code of the country the database holds for ip, as CountryCode reads it (#4322), "" when ip is not
// an address, the database holds no record for it, or the record has no country code. The error is a database that cannot be read or looked up in.
func Country(db, ip string) (string, error) {
	d := Database{Path: db}
	defer d.Close()
	return d.Country(ip)
}

// Country is the package's Country, in d.
func (d *Database) Country(ip string) (string, error) {
	res, ok, err := d.lookup(ip)
	if !ok {
		return "", err
	}
	return CountryCode(res)
}

// CountryCode is the ISO code of the country that res, a record of a country database, names: country_code in IPinfo Lite, where country is
// the name (issue #291), else GeoLite2's country.iso_code; "" when it has neither, or one that is no ISO code: the
// answer goes into the event logs, which are CSV files.
func CountryCode(res maxminddb.Result) (code string, err error) {
	if err = res.DecodePath(&code, "country_code"); err == nil && code == "" {
		err = res.DecodePath(&code, "country", "iso_code")
	}
	if !isoCode(code) {
		code = ""
	}
	return code, err
}

// ASN ports the former `pfblockerng.sh iptoasn` (#4322): the record the ASN database (asn.mmdb) holds for ip,
// flattened as that function's mmdblookup pipeline printed it, the ASN blob of docs/misc/alerts-reports-pipeline.md:
//
//	"  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |"
//
// one " <key>:  <value> |" per key in key order (" <key>:  |" for an empty value), the key asn written " ASN", each
// value without the characters "{}, and with field separators replaced by spaces; runs of white space become one space. "" when ip is not an address or the database holds
// no record for it. A record of IPinfo Lite gives the same blob, and "" when it names no AS; one of
// IP2Location gives it with an empty domain (issue #291). The error is a database that cannot be read or looked up in.
func ASN(db, ip string) (string, error) {
	d := Database{Path: db}
	defer d.Close()
	return d.ASN(ip)
}

// ASN is the package's ASN, in d.
func (d *Database) ASN(ip string) (string, error) {
	rec, err := d.asRecord(ip)
	if rec == nil {
		return "", err
	}
	var blob strings.Builder
	for _, key := range slices.Sorted(maps.Keys(rec)) {
		label := key
		if key == "asn" {
			label = " ASN"
		}
		value := strings.Map(func(r rune) rune {
			if strings.ContainsRune("|:｜：", r) {
				return ' '
			}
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

// AS is an autonomous system as the ASN database has it.
type AS struct {
	Number uint32 `json:"number"`
	Name   string `json:"name"`   // "": the database has none
	Domain string `json:"domain"` // likewise
}

// AS is the AS of ip, the fields that ASN writes as one text (#6818); nil when the database has no AS for ip.
func (d *Database) AS(ip string) (*AS, error) {
	rec, err := d.asRecord(ip)
	if rec == nil {
		return nil, err
	}
	text := func(key string) string { s, _ := rec[key].(string); return s }
	number, err := strconv.ParseUint(strings.TrimPrefix(text("asn"), "AS"), 10, 32)
	if err != nil || number == 0 {
		return nil, nil
	}
	return &AS{Number: uint32(number), Name: text("name"), Domain: text("domain")}, nil
}

// asRecord is the record of ip with the keys of asn.mmdb (asn, domain and name), whichever database it is of; nil when there is none, or one of Lite names no AS.
func (d *Database) asRecord(ip string) (map[string]any, error) {
	res, ok, err := d.lookup(ip)
	if !ok {
		return nil, err
	}
	var rec map[string]any
	if err := res.Decode(&rec); err != nil {
		return nil, err
	}
	if _, lite := rec["country_code"]; lite {
		text := func(key string) string { s, _ := rec[key].(string); return s } // Lite leaves an empty field out, where asn.mmdb has it empty
		if text("asn") == "" {
			return nil, nil
		}
		rec = map[string]any{"asn": text("asn"), "domain": text("as_domain"), "name": text("as_name")}
	}
	if _, ok := rec["autonomous_system_number"]; ok {
		var as ip2locationAS
		if err := res.Decode(&as); err != nil {
			return nil, err
		}
		asn, name := as.values()
		rec = map[string]any{"asn": asn, "domain": "", "name": name}
	}
	return rec, nil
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

// lookup is the record the database holds for ip, one that decodes to nothing when it holds none; not ok when ip is not an address or the
// database cannot be read, which is the error.
func (d *Database) lookup(ip string) (res maxminddb.Result, ok bool, err error) {
	if d.reader == nil {
		if _, err := d.Refresh(); err != nil {
			return res, false, err
		}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return res, false, nil
	}
	return d.reader.Lookup(addr), true, nil
}
