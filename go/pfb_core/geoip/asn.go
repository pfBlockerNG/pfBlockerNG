package geoip

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ASNTable ports the former `pfblockerng.sh asn_table`: IPinfo's asn.csv becomes pfblockerng_asn.txt, the AS choices the IP page's ASN
// field offers, one "AS<number> [ <name> ]" line per AS number.
type ASNTable struct {
	CSV    string    // asn.csv ($pathasncsv)
	Table  string    // pfblockerng_asn.txt ($pathasntable)
	Now    time.Time // the Extras log line's time
	Log    io.Writer // the Extras log
	ErrLog io.Writer // the error log: a file that cannot be read as CSV is reported here
}

// Run converts asn.csv when it is a file, and publishes the table whole: false leaves the previous table in place, where
// today's shell truncates it first. It is release/4.0's asn_table over every record after the first: the asn and name columns
// of each record read as CSV, then
//
//	sort -nu | tr -d '"' | sed -e 's/,/ [ /' -e 's/$/ ]/' -e 's/^/AS/'
//
// read byte by byte, as the C locale reads it: the first two bytes of the asn field come off, not the first two characters,
// and a number has no thousands separator. The table is a new file of mode 0644 renamed over the path, where the shell's >
// keeps the old file's mode and writes through a symbolic link.
//
// The read is strict CSV: a quote opens a field only at its start, and inside it "" is a quote. Any other quote, a field still
// open at the end of the file, or a read error is a bad file: the previous table stays and the failure is logged. IPinfo's
// CSV writer never emits a bare quote. A file that gives no row at all is a bad download too: the previous table stays.
func (a ASNTable) Run(ctx context.Context) bool {
	if info, err := os.Stat(a.CSV); err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(a.CSV)
	if err != nil {
		return false
	}
	defer f.Close()
	first := map[sortNumber][]byte{} // sort -nu keeps the first line of each value, in file order
	r := csv.NewReader(f)
	r.FieldsPerRecord, r.ReuseRecord = -1, true
	for n := 0; ; n++ {
		if n%4096 == 0 && ctx.Err() != nil {
			return false
		}
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			a.logUnreadable()
			return false
		}
		if n == 0 || len(rec) < 3 || len(rec[2]) == 0 {
			continue
		}
		row := asnRow(rec)
		if key := readNumber(row); first[key] == nil {
			first[key] = row
		}
	}
	if len(first) == 0 { // no row gives a line: an empty or header-only file is a bad download, not an empty table
		a.logUnreadable()
		return false
	}
	keys := slices.SortedFunc(maps.Keys(first), sortNumber.cmp)
	var out bytes.Buffer
	for _, k := range keys {
		out.WriteString("AS")
		out.Write(bytes.Replace(bytes.ReplaceAll(first[k], []byte(`"`), nil), []byte(","), []byte(" [ "), 1))
		out.WriteString(" ]\n")
	}
	if !a.publish(ctx, out.Bytes()) {
		return false
	}
	if a.Log != nil {
		io.WriteString(a.Log, "ASN Lookup Table has been updated [ "+a.Now.Format(time.DateTime)+" ]\n")
	}
	return true
}

// logUnreadable reports a file that cannot be used to the error log, as release/4.0's asn_table does.
func (a ASNTable) logUnreadable() {
	if a.ErrLog != nil {
		io.WriteString(a.ErrLog, "ASN Lookup Table not updated, "+a.CSV+" could not be read as CSV [ "+a.Now.Format(time.DateTime)+" ]\n")
	}
}

// publish writes the table beside the live one and renames it over it.
func (a ASNTable) publish(ctx context.Context, body []byte) bool {
	tmp, err := os.CreateTemp(filepath.Dir(a.Table), "."+filepath.Base(a.Table)+".*")
	if err != nil {
		return false
	}
	_, werr := tmp.Write(body)
	err = errors.Join(werr, tmp.Chmod(0o644), tmp.Sync(), tmp.Close(), ctx.Err())
	if err == nil {
		err = rename(tmp.Name(), a.Table)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return false
	}
	return true
}

// asnRow is the table row of a record: the asn field (the third) without its first two bytes, a comma, and the name (the
// fourth, empty when the record has none). A quoted field over several lines is joined with a space.
func asnRow(rec []string) []byte {
	asn, name := strings.ReplaceAll(rec[2], "\n", " "), ""
	if len(rec) > 3 {
		name = strings.ReplaceAll(rec[3], "\n", " ")
	}
	return []byte(asn[min(2, len(asn)):] + "," + name)
}

// sortNumber is the value `sort -n` reads at the start of a line: blanks, a minus sign, digits, then a point and digits.
// The digits are kept as text, so a value of any length compares exactly; zero is never negative.
type sortNumber struct {
	neg         bool
	whole, frac string // whole without its leading zeros, frac without its trailing ones
}

func readNumber(b []byte) sortNumber {
	digits := func(i int) int {
		for i < len(b) && '0' <= b[i] && b[i] <= '9' {
			i++
		}
		return i
	}
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	var n sortNumber
	if i < len(b) && b[i] == '-' {
		n.neg = true
		i++
	}
	end := digits(i)
	n.whole = strings.TrimLeft(string(b[i:end]), "0")
	if end < len(b) && b[end] == '.' {
		n.frac = strings.TrimRight(string(b[end+1:digits(end+1)]), "0")
	}
	n.neg = n.neg && (n.whole != "" || n.frac != "")
	return n
}

func (x sortNumber) cmp(y sortNumber) int {
	if x.neg != y.neg {
		if x.neg {
			return -1
		}
		return 1
	}
	c := cmp.Or(cmp.Compare(len(x.whole), len(y.whole)), strings.Compare(x.whole, y.whole), strings.Compare(x.frac, y.frac))
	if x.neg {
		return -c
	}
	return c
}
