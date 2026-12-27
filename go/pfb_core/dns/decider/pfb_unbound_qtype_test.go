// DNSBL decides every query type of a listed name: an address type keeps its sinkhole, and every other type is answered
// NODATA (NXDOMAIN in the NXDOMAIN modes) by the module and logged. Unbound gets the names that are not blocked, and DS
// and DNSKEY of a name only an exact-match entry lists.
package decider

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

type qtType struct {
	name  string
	qtype uint16
	text  string // the type as dnsbl.log writes it
}

// qtNonAddressTypes are query types a client can ask for a listed name besides A, AAAA and ANY: well-known ones, the
// DNSSEC ones a stub validator asks, and a private-use type.
var qtNonAddressTypes = []qtType{
	{"SOA", 6, "SOA"},
	{"NULL", 10, "TYPE10"},
	{"HINFO", 13, "TYPE13"},
	{"NAPTR", 35, "TYPE35"},
	{"DS", 43, "DS"},
	{"RRSIG", 46, "RRSIG"},
	{"NSEC", 47, "NSEC"},
	{"DNSKEY", 48, "DNSKEY"},
	{"NSEC3", 50, "NSEC3"},
	{"CAA", 257, "TYPE257"},
	{"private use", 65399, "TYPE65399"},
	{"PTR", RR_TYPE_PTR, "PTR"},
	{"TXT", RR_TYPE_TXT, "TXT"},
}

// qtExactTypes are the non-address types blocked for a name only an exact-match entry lists: its DS and DNSKEY go to
// Unbound (pfb_unbound_qtype_exact_test.go).
var qtExactTypes = slices.DeleteFunc(slices.Clone(qtNonAddressTypes), func(tc qtType) bool {
	return tc.qtype == RR_TYPE_DS || tc.qtype == RR_TYPE_DNSKEY
})

func TestOperateDnsblBlocksAListedNameForEveryQueryType(t *testing.T) {
	for _, tc := range qtExactTypes {
		m := opDnsblModule(t, opEvil, nil)
		q := opQstate("evil.com.", tc.qtype, "192.0.2.1")
		if q.noCacheStore != 0 || q.returnMsg != nil { // before-state: an untouched, cacheable query
			t.Fatalf("%s: (noCacheStore, returnMsg) = (%d, %v) before operate, want (0, nil)", tc.name, q.noCacheStore, q.returnMsg)
		}
		opWantState(t, tc.name, opOperate(m, MODULE_EVENT_NEW, q), MODULE_FINISHED)
		opSections(t, tc.name, q, nil, []string{"evil.com. 3600 IN SOA " + opSOA})
		if q.returnMsg == nil {
			continue
		}
		if q.returnRcode != RCODE_NOERROR || q.noCacheStore != 1 || q.returnMsg.qinfo.qtype != tc.qtype {
			t.Errorf("%s: (rcode, noCacheStore, reply qtype) = (%d, %d, %d), want (0, 1, %d): an uncached NODATA for the asked type",
				tc.name, q.returnRcode, q.noCacheStore, q.returnMsg.qinfo.qtype, tc.qtype)
		}
		if d := opMemo(t, m, "evil.com"); !opIsBlock(d) {
			t.Errorf("%s: memo = %+v, want the block verdict", tc.name, d)
		}
	}
}

func TestOperateDnsblNxdomainModeAnswersNxdomainForEveryQueryType(t *testing.T) {
	for _, log := range []string{"3", "4"} {
		for _, tc := range qtExactTypes {
			m := opDnsblModule(t, func(s *snapshot) { opBlockData(s, "evil.com", log, 0); opFeed(s, 0, "TestFeed", "TestGroup") }, nil)
			q := opQstate("evil.com.", tc.qtype, "192.0.2.1")
			what := fmt.Sprintf("log %s %s", log, tc.name)
			opWantState(t, what, opOperate(m, MODULE_EVENT_NEW, q), MODULE_FINISHED)
			if q.returnRcode != RCODE_NXDOMAIN || q.returnMsg != nil || q.noCacheStore != 1 {
				t.Errorf("%s: (rcode, returnMsg, noCacheStore) = (%d, %v, %d), want a bare uncached NXDOMAIN", what, q.returnRcode, q.returnMsg, q.noCacheStore)
			}
		}
	}
}

func TestOperateDnsblZoneEntryBlocksEveryQueryTypeBelowIt(t *testing.T) {
	// A blacklisted TLD is a zone entry of the DNSBL_TLD group.
	for _, tc := range qtNonAddressTypes {
		m := opDnsblModule(t, func(s *snapshot) {
			s.zoneDB["xyz"] = &blockEntry{log: "1", index: 0, band: 1}
			opFeed(s, 0, "DNSBL_TLD", "DNSBL_TLD")
		}, nil)
		q := opQstate("sub.example.xyz.", tc.qtype, "192.0.2.1")
		opWantState(t, tc.name, opOperate(m, MODULE_EVENT_NEW, q), MODULE_FINISHED)
		opSections(t, tc.name, q, nil, []string{"sub.example.xyz. 3600 IN SOA " + opSOA})
	}
}

func TestOperateDnsblLeavesWhatIsNotBlockedToUnboundForEveryQueryType(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fill  func(*snapshot)
		set   func(*pfbSettings)
		seed  *dnsblDecision // a block verdict already memoized for evil.com
		qname string
	}{
		{"an unlisted name", opEvil, nil, nil, "good.com."},
		{"a whitelisted listed name", func(s *snapshot) { opEvil(s); s.whiteDB["evil.com"] = whiteEntry{legacy: true} }, nil, nil, "evil.com."},
		{"a reverse lookup of a listed in-addr.arpa name", func(s *snapshot) { opBlockData(s, "1.0.0.10.in-addr.arpa", "1", 0); opFeed(s, 0, "F", "G") }, nil, nil, "1.0.0.10.in-addr.arpa."},
		// Loaded block data turns the gate on, so only the gate keeps the memoized block from being served.
		{"the master gate off", nil, func(s *pfbSettings) { s.pythonBlacklist = false }, opBlockVerdict(nil), "evil.com."},
	} {
		for _, qt := range qtNonAddressTypes {
			if strings.HasSuffix(tc.qname, ".in-addr.arpa.") && qt.qtype != RR_TYPE_PTR {
				continue // blocked like any other listed name (issue #6021)
			}
			m := opDnsblModule(t, tc.fill, tc.set)
			if tc.seed != nil {
				opSeed(m, "evil.com", tc.seed)
			}
			q := opQstate(tc.qname, qt.qtype, "192.0.2.1")
			what := tc.name + " " + qt.name
			opWantState(t, what, opOperate(m, MODULE_EVENT_NEW, q), MODULE_WAIT_MODULE)
			if q.returnMsg != nil {
				t.Errorf("%s: returnMsg = %v, want none: Unbound answers", what, q.returnMsg)
			}
		}
	}
}

// qtSOAReply is Unbound's answer to an SOA query: one SOA record of the queried name.
func qtSOAReply(t *testing.T) func(wire []byte) []byte {
	return func(wire []byte) []byte {
		name := parse(t, wire).Questions[0].Name
		return replyTo(t, wire, 0, opRR(t, name+" 300 IN SOA ns."+name+" hostmaster."+name+" 7 3600 900 604800 300"))
	}
}

// qtWantNodata fails the test unless reply is the module's NODATA for name: NOERROR, no answer, one SOA of the
// placeholder zone in AUTHORITY.
func qtWantNodata(t *testing.T, what string, reply []byte, name string) {
	t.Helper()
	if reply == nil {
		t.Errorf("%s: no reply, want the module's NODATA", what)
		return
	}
	msg := parse(t, reply)
	want := opRR(t, name+" 3600 IN SOA "+opSOA)
	if msg.Rcode() != RCODE_NOERROR || len(msg.Answers) != 0 || len(msg.Authority) != 1 || !sameRRs(msg.Authority, []dnswire.RR{want}) {
		t.Errorf("%s: (rcode, answers, authority) = (%d, %v, %v), want (0, none, [%s 3600 IN SOA %s])", what, msg.Rcode(), msg.Answers, msg.Authority, name, opSOA)
	}
}

// Scenario: a listed name is asked for a non-address type through the gateway.
// Given a module that blocks lf1.example from a feed, when a LAN client asks for each type,
// then the gateway answers NODATA itself, never asks Unbound, and writes one dnsbl.log row per type with its type.
func TestResolveAnswersAListedNameForEveryQueryTypeItselfAndLogsIt(t *testing.T) {
	dir := t.TempDir()
	m, f := moduleWithLogs(t, dir)
	unbound := &recorder{answer: qtSOAReply(t)}
	for _, tc := range qtExactTypes {
		reply := f.Resolve(qtypeWire(t, "lf1.example.", tc.qtype), "192.0.2.10", unbound.forward, "UDP", "", "")
		qtWantNodata(t, tc.name, reply, "lf1.example.")
	}
	if len(unbound.wires) != 0 {
		t.Errorf("Unbound was asked %d times, want never: a listed name is decided by the module for every type", len(unbound.wires))
	}
	m.stopLogging() // flushes
	rows := strings.Split(strings.TrimSuffix(readLog(t, filepath.Join(dir, "dnsbl.log")), "\n"), "\n")
	if len(rows) != len(qtExactTypes) {
		t.Fatalf("dnsbl.log has %d rows %q, want %d: one per type", len(rows), rows, len(qtExactTypes))
	}
	stamp := `\d{4}-\d\d-\d\d \d\d:\d\d:\d\d`
	for i, tc := range qtExactTypes {
		want := regexp.MustCompile(`^DNSBL-python,` + stamp + `,lf1\.example,192\.0\.2\.10,Python,DNSBL,G1,lf1\.example,F1,\+,` + tc.text + `,UDP,,$`)
		if !want.MatchString(rows[i]) {
			t.Errorf("dnsbl.log row %d = %q, want the %s block row with type %s", i, rows[i], tc.name, tc.text)
		}
	}
}

// qtLogRows flushes m's logs and returns dnsbl.log's rows in dir, split into fields; none when nothing was logged.
func qtLogRows(t *testing.T, m *pfbUnbound, dir string) [][]string {
	t.Helper()
	m.stopLogging() // flushes
	if _, err := os.Stat(filepath.Join(dir, "dnsbl.log")); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var rows [][]string
	for _, line := range strings.Split(readLog(t, filepath.Join(dir, "dnsbl.log")), "\n") {
		if line != "" {
			rows = append(rows, strings.Split(line, ","))
		}
	}
	return rows
}

// Scenario: an NXDOMAIN-mode entry is asked for every non-address type, twice.
// Given a zone entry that logs (3) or one the user made silent (4), when a LAN client asks for each type twice,
// then every reply is NXDOMAIN; the logging entry writes a row per query with its real type, the repeat marked as a
// duplicate; and the silent one writes none.
func TestResolveNxdomainModeLogsEveryQueryTypeUnlessTheEntryIsSilent(t *testing.T) {
	for _, log := range []string{"3", "4"} {
		t.Run("log type "+log, func(t *testing.T) {
			dir := t.TempDir()
			m, f := moduleWithLogs(t, dir)
			opInstall(t, m, opEnable, func(s *snapshot) {
				s.zoneDB["evil.com"] = &blockEntry{log: log, index: 0, band: 1} // an exact entry leaves DS and DNSKEY to Unbound
				opFeed(s, 0, "TestFeed", "TestGroup")
			})
			unbound := &recorder{answer: qtSOAReply(t)}
			var want, got []string
			for _, tc := range qtNonAddressTypes {
				for _, mark := range []string{"+", "-"} {
					reply := f.Resolve(qtypeWire(t, "evil.com.", tc.qtype), "192.0.2.10", unbound.forward, "UDP", "", "")
					if reply == nil || parse(t, reply).Rcode() != RCODE_NXDOMAIN {
						t.Errorf("%s: reply %x, want NXDOMAIN", tc.name, reply)
					}
					if log == "3" {
						want = append(want, "evil.com 192.0.2.10 "+mark+" "+tc.text)
					}
				}
			}
			if len(unbound.wires) != 0 {
				t.Errorf("Unbound was asked %d times, want never", len(unbound.wires))
			}
			for _, row := range qtLogRows(t, m, dir) {
				got = append(got, strings.Join([]string{row[2], row[3], row[9], row[10]}, " "))
			}
			if !slices.Equal(got, want) {
				t.Errorf("dnsbl.log (name, client, mark, type) = %q, want %q", got, want)
			}
		})
	}
}

// Scenario: an unlisted alias of a listed name is asked for every non-address type.
// Given CNAME validation on and evil.com listed, when Unbound answers the alias with a CNAME to evil.com plus a record,
// then the client gets the module's NODATA for the alias instead, and the block is logged with its real type.
func TestResolveBlocksAnAliasOfAListedNameForEveryQueryType(t *testing.T) {
	dir := t.TempDir()
	m, f := moduleWithLogs(t, dir)
	opInstall(t, m, func(s *pfbSettings) { opEnable(s); s.pythonCname = true }, opEvil)
	var want, got []string
	for _, tc := range qtNonAddressTypes {
		alias := fmt.Sprintf("alias%d.example", tc.qtype) // tells the log rows apart
		unbound := &recorder{answer: func(wire []byte) []byte {
			return replyTo(t, wire, 0, opRR(t, alias+". 300 IN CNAME evil.com."), opRR(t, "evil.com. 300 IN TXT \"data\""))
		}}
		reply := f.Resolve(qtypeWire(t, alias+".", tc.qtype), "192.0.2.10", unbound.forward, "UDP", "", "")
		qtWantNodata(t, tc.name, reply, alias+".")
		if len(unbound.wires) != 1 {
			t.Errorf("%s: Unbound was asked %d times, want once: the alias itself is not listed", tc.name, len(unbound.wires))
		}
		want = append(want, alias+" "+tc.text)
	}
	for _, row := range qtLogRows(t, m, dir) {
		got = append(got, row[2]+" "+row[10])
	}
	if !slices.Equal(got, want) {
		t.Errorf("dnsbl.log (name, type) = %q, want %q", got, want)
	}
}
