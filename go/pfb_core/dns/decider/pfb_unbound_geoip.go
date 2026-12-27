// Go translation of the GeoIP half of get_details_reply and of init_standard's MaxMind open: the country code a reply
// row shows for an address in its answer.
package decider

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// openMaxmind is init_standard's open of the reader for DNS Reply GeoIP logging: only when DNS Reply Logging is on and
// the database is installed. A database that does not open is reported and the module runs without GeoIP.
func (m *pfbUnbound) openMaxmind() {
	if m.maxmindFor(m.pfb.pythonReply) {
		m.pfb.pythonMaxmind = true
	}
}

// maxmindFor is whether the reader is open once DNS Reply Logging is on or off as replyLogging says: it opens it when the
// logging is on and it is not open yet. A Core settings swap that turns the logging on opens it so; one that turns it
// off leaves it open for the next time, unused.
func (m *pfbUnbound) maxmindFor(replyLogging bool) bool {
	m.maxmindMu.RLock()
	open := m.maxmind != nil
	m.maxmindMu.RUnlock()
	if open || !replyLogging || !isFile(m.maxmindDB) {
		return open && replyLogging
	}
	reader, file := m.readMaxmind()
	if reader == nil {
		return false
	}
	m.maxmindMu.Lock()
	m.maxmind, m.maxmindFile = reader, file
	m.maxmindMu.Unlock()
	return true
}

// readMaxmind opens the database there is now; nil when it does not open, which is reported.
func (m *pfbUnbound) readMaxmind() (*maxminddb.Reader, os.FileInfo) {
	file, err := os.Stat(m.maxmindDB) // before the open: a file that replaces it meanwhile is then taken for a new one
	if err == nil {
		var reader *maxminddb.Reader
		if reader, err = maxminddb.Open(m.maxmindDB); err == nil {
			return reader, file
		}
	}
	pyStderr("[pfBlockerNG]: Failed to open MaxMind DB: " + err.Error())
	return nil, nil
}

// refreshMaxmind opens the database an Update published since the reader was opened (issue #5907: MaxMind requires current data). One that
// does not open leaves the reader as it is.
func (m *pfbUnbound) refreshMaxmind() {
	m.maxmindMu.RLock()
	open, was := m.maxmind != nil, m.maxmindFile
	m.maxmindMu.RUnlock()
	now, err := os.Stat(m.maxmindDB)
	if !open || err != nil || os.SameFile(now, was) && now.ModTime().Equal(was.ModTime()) && now.Size() == was.Size() {
		return
	}
	reader, file := m.readMaxmind()
	if reader == nil {
		return
	}
	m.maxmindMu.Lock()
	if m.maxmind != nil { // else closed meanwhile
		m.maxmind, m.maxmindFile, reader = reader, file, m.maxmind
	}
	m.maxmindMu.Unlock()
	reader.Close()
}

// closeMaxmind is deinit's close of the reader. It waits for the lookups in flight, which are short, and a lookup that
// starts after it finds no reader.
func (m *pfbUnbound) closeMaxmind() {
	m.maxmindMu.Lock()
	defer m.maxmindMu.Unlock()
	if m.maxmind != nil {
		m.maxmind.Close()
		m.maxmind = nil
	}
}

// geoIPCode is the country (else the continent) of the address in the reply column: prv for a private one, l.b. for a
// loopback one, unk for anything that is not an address, is not in the database or fails to look up (a scope id the
// reader refuses is such a failure). rAddr comes from the answer: a failure is written at most once per
// SILENCE_LOG_INTERVAL, else each distinct answer would add a py_error.log row.
func (m *pfbUnbound) geoIPCode(settings *pfbSettings, rAddr string) string {
	if m.maxmindCheck.due(m.now()) {
		m.refreshMaxmind()
	}
	code, failure := m.geoIPLookup(settings, rAddr)
	if failure != "" && m.geoIPFloor.due(m.now()) {
		pyStderr(failure) // after the reader is released: a write that waits does not hold Close off
	}
	return code
}

// geoIPLineBreaks writes CR and LF in logText's \DDD form. The reply row folds them to a space instead (csvRow); the
// failure line is not a CSV row, so it keeps them visible.
var geoIPLineBreaks = strings.NewReplacer("\r", `\013`, "\n", `\010`)

// geoIPShownMax is the most bytes of rAddr the failure line shows; a longer value is cut there and its length given.
const geoIPShownMax = 64

// geoIPShown is rAddr as the failure line names it: whole up to geoIPShownMax bytes, else its first bytes (cut at a
// character boundary) and "...(<length> bytes)", so that the row stays short whatever the answer holds.
func geoIPShown(rAddr string) string {
	if len(rAddr) <= geoIPShownMax {
		return rAddr
	}
	cut := geoIPShownMax
	for cut > 0 && !utf8.RuneStart(rAddr[cut]) {
		cut--
	}
	return fmt.Sprintf("%s...(%d bytes)", rAddr[:cut], len(rAddr))
}

// geoIPLineText is rAddr for the failure line: logText, with CR and LF escaped as well, so that the line stays one row,
// and each byte that is not UTF-8 as its \DDD, so that the row is valid UTF-8.
func geoIPLineText(rAddr string) string {
	return withInvalidBytes(geoIPLineBreaks.Replace(logText(rAddr)), func(b *strings.Builder, c byte) {
		fmt.Fprintf(b, "\\%03d", c)
	})
}

// geoIPRepr is pysem.Repr of rAddr for the failure line, each byte that is not UTF-8 taken as Python's surrogateescape
// decodes it (U+DC80 to U+DCFF): repr writes it as \udcXX, and the row stays valid UTF-8.
func geoIPRepr(rAddr string) string {
	return pysem.Repr(withInvalidBytes(rAddr, func(b *strings.Builder, c byte) { pysem.WriteRune(b, 0xDC00|rune(c)) }))
}

// withInvalidBytes is v with each byte that is not part of valid UTF-8 written by write instead.
func withInvalidBytes(v string, write func(b *strings.Builder, c byte)) string {
	if utf8.ValidString(v) {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); {
		r, size := utf8.DecodeRuneInString(v[i:])
		if r == utf8.RuneError && size == 1 {
			write(&b, v[i])
		} else {
			b.WriteString(v[i : i+size])
		}
		i += size
	}
	return b.String()
}

// geoIPLookup is geoIPCode's lookup under the reader's lock; failure is the stderr line of a lookup that failed, for the
// caller to write once the lock is released.
func (m *pfbUnbound) geoIPLookup(settings *pfbSettings, rAddr string) (code, failure string) {
	const unknown = "unk"
	m.maxmindMu.RLock() // a lookup that is running holds Close off; one that starts after Close finds no reader
	defer m.maxmindMu.RUnlock()
	if !settings.pythonMaxmind || m.maxmind == nil {
		return unknown, ""
	}
	switch rAddr {
	case "", "Unknown", "NXDOMAIN", "NODATA", "DNSSEC", "SOA", "NS":
		return unknown, ""
	}
	packed, err := pysem.IPAddress(rAddr)
	if err != nil {
		return unknown, ""
	}
	switch {
	case pysem.IsPrivate(packed):
		return "prv", ""
	case pysem.IsLoopback(packed):
		return "l.b.", ""
	}
	// maxminddb's get() takes the text, and libmaxminddb refuses a scope id that is not a decimal number up to 2**32-1
	// (what an interface name is), as a ValueError: unk. pysem drops the scope from the packed address.
	if _, scope, scoped := strings.Cut(rAddr, "%"); scoped {
		if _, err := strconv.ParseUint(scope, 10, 32); err != nil {
			shown := geoIPShown(rAddr)
			return unknown, fmt.Sprintf("[pfBlockerNG]: MaxMind Reader failed: %s does not appear to be an IPv4 or IPv6 address.: IP: %s", geoIPRepr(shown), geoIPLineText(shown))
		}
	}
	addr, _ := netip.AddrFromSlice(packed)
	found := m.maxmind.Lookup(addr)
	if code, err := geoip.CountryCode(found); err == nil && code != "" {
		return code, ""
	}
	var record geoRecord // the continent, or what is wrong with the record
	if err := found.Decode(&record); err != nil {
		return unknown, fmt.Sprintf("[pfBlockerNG]: MaxMind Reader failed: %v: IP: %s", err, geoIPLineText(geoIPShown(rAddr)))
	}
	return record.code(), ""
}

// geoRecord is the part of a GeoLite2 Country record the reply row reads; a nil member is a key the record lacks.
type geoRecord struct {
	Country *struct {
		IsoCode *string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Continent *struct {
		Code *string `maxminddb:"code"`
	} `maxminddb:"continent"`
}

// code is the country's ISO code; a record with a country but no code is unk, not its continent's, which answers only
// for a record with no country at all. A record that is neither (or not found: the zero record) is unk.
func (r *geoRecord) code() string {
	switch {
	case r.Country != nil && r.Country.IsoCode != nil:
		return *r.Country.IsoCode
	case r.Country == nil && r.Continent != nil && r.Continent.Code != nil:
		return *r.Continent.Code
	}
	return "unk"
}
