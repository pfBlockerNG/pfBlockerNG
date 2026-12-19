// Tests for the Go translation of pfb_unbound.py's module config read (init_standard up to the rcodeDB block,
// parse_tld_allow, _parse_ini_int, _load_ini_config, IdnMode) and its operate() skeleton. They mirror
// tests/test_pfb_unbound.py (TestParseTldAllow, TestParseIniInt, TestFeedSuffixPolicyIniRead) and
// tests/test_adr28_cfg_adapters.py (the idn_mode truth table); the expected values are the Python source's.
package decider

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func modCaptureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	previous := logOutput
	logOutput = &out
	t.Cleanup(func() { logOutput = previous })
	drainPyError() // what the modules of the test write to sys.stderr is in py_error.log
	return &out
}

// modIniDir is a fresh module directory holding the given pfb_unbound.ini.
func modIniDir(t *testing.T, ini string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pfb_unbound.ini"), []byte(ini), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func modMust(t *testing.T, dir string) *pfbUnbound {
	t.Helper()
	m, err := initStandard(MODULE_ID, dir, testLogDir)
	if err != nil || m == nil {
		t.Fatalf("initStandard(%q) = (%v, %v), want a module and nil", dir, m, err)
	}
	stopModule(t, m)
	return m
}

// modMain boots a module whose ini holds only a [MAIN] section with the given lines.
func modMain(t *testing.T, lines ...string) *pfbUnbound {
	t.Helper()
	return modMust(t, modIniDir(t, "[MAIN]\n"+strings.Join(lines, "\n")+"\n"))
}

// modDefaults is what init_standard sets before any ini key is read, typed out from pfb_unbound.py lines
// 1643-1840 (zero values are the Python False / "" / 0 defaults).
func modDefaults(dir string) pfbSettings {
	in := func(name string) string { return filepath.Join(dir, name) }
	return pfbSettings{
		idnMode:                 IdnModeOff,
		pythonIdnBlockMalicious: true,
		pslIncludePrivate:       true,
		pslFeedPrivatePolicy:    "honor",
		pslFeedIcannPolicy:      "honor",
		decisiondbMax:           10000,

		pfbPyDnsbl:    in("pfb_py_dnsbl.sqlite"),
		pfbPyResolver: in("pfb_py_resolver.sqlite"),
	}
}

// modDiff reports every pfb field that differs, by name; an empty slice equals a nil one.
func modDiff(t *testing.T, what string, got, want pfbSettings) {
	t.Helper()
	g, w := reflect.ValueOf(got), reflect.ValueOf(want)
	for i := range g.NumField() {
		gf, wf := g.Field(i), w.Field(i)
		if gf.Kind() == reflect.Slice && gf.Len() == 0 && wf.Len() == 0 {
			continue
		}
		if fmt.Sprintf("%#v", gf) != fmt.Sprintf("%#v", wf) {
			t.Errorf("%s: pfb.%s = %#v, want %#v", what, g.Type().Field(i).Name, gf, wf)
		}
	}
}

// decisiondb_max is a Python int; past the build's int range the LRU cap saturates instead of wrapping.
func TestIntOfKeepsTheValueOrSaturates(t *testing.T) {
	for _, c := range []struct{ in, want int64 }{
		{5, 5}, {-5, -5}, {0, 0},
		{4294967296, min(4294967296, math.MaxInt)},
		{math.MaxInt64, math.MaxInt}, {math.MinInt64, math.MinInt},
	} {
		if got := intOf(c.in); int64(got) != c.want {
			t.Errorf("intOf(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestIdnModeTokens(t *testing.T) {
	for mode, token := range map[IdnMode]string{IdnModeAll: "on", IdnModeConfusable: "confusable", IdnModeOff: "off"} {
		if string(mode) != token {
			t.Errorf("IdnMode backing value = %q, want %q (the canonical ini token)", string(mode), token)
		}
	}
	if IDN_MODE_OFF != "off" || IDN_MODE_ALL != "on" || IDN_MODE_CONFUSABLE != "confusable" {
		t.Errorf("IDN_MODE_* = (%q, %q, %q), want (off, on, confusable)", IDN_MODE_OFF, IDN_MODE_ALL, IDN_MODE_CONFUSABLE)
	}
}

func TestInitStandardEmptyMainSection(t *testing.T) {
	dir := modIniDir(t, "[MAIN]\n")
	m := modMust(t, dir)
	want := modDefaults(dir)
	modDiff(t, "empty [MAIN]", m.pfb, want)
	wantRcodes := map[int]string{
		0: "NoError", 1: "FormErr", 2: "ServFail", 3: "NXDOMAIN", 4: "NotImp", 5: "Refused", 6: "YXDomain", 7: "YXRRSet",
		8: "NXRRSet", 9: "NotAuth", 10: "NotZone", 11: "DSOTYPENI", 16: "BADVERS", 17: "BADKEY", 18: "BADTIME",
		19: "BADMODE", 20: "BADNAME", 21: "BADALG", 22: "BADTRUNC", 23: "BADCOOKIE",
	}
	if !reflect.DeepEqual(m.rcodeDB, wantRcodes) {
		t.Errorf("rcodeDB = %v, want %v", m.rcodeDB, wantRcodes)
	}
}

func TestInitStandardWarnsWhenTheLegacyControlTransportIsOn(t *testing.T) {
	const text = "pfb_dns_proxy warning: [pfBlockerNG]: DNSBL Control legacy DNS-TXT transport is enabled. It is deprecated and less " +
		"secure than the CLI and will be removed in a future release; migrate CRON/Scheduler tasks to the 'pfblockerng dnsbl-control' CLI.\n"
	logs := modCaptureLog(t)
	modMain(t, "python_control = on", "python_control_legacy = on")
	if logs.String() != text {
		t.Errorf("log with python_control_legacy on = %q, want %q", logs.String(), text)
	}
	for _, line := range []string{"python_control_legacy = off", "python_control = on"} {
		logs.Reset()
		modMain(t, line)
		if logs.Len() != 0 {
			t.Errorf("log with %q = %q, want nothing", line, logs.String())
		}
	}
}

// pfb_unbound.py keeps its settings in module globals; the Go module keeps them in the value initStandard returns.
func TestTwoBootedModulesShareNoState(t *testing.T) {
	modCaptureLog(t)
	a := modMust(t, modIniDir(t, "[MAIN]\npython_enable = true\n"))
	b := modMust(t, modIniDir(t, "[MAIN]\npython_control = on\n"))
	if !a.pfb.pythonEnable || a.pfb.pythonControl || b.pfb.pythonEnable || !b.pfb.pythonControl {
		t.Errorf("(a.pythonEnable, a.pythonControl, b.pythonEnable, b.pythonControl) = (%v, %v, %v, %v), want (true, false, false, true)",
			a.pfb.pythonEnable, a.pfb.pythonControl, b.pfb.pythonEnable, b.pfb.pythonControl)
	}
	if a.pfb.pfbPyDnsbl == b.pfb.pfbPyDnsbl {
		t.Errorf("both modules resolve their files to %q, want one per module directory", a.pfb.pfbPyDnsbl)
	}
	a.rcodeDB[3] = "changed"
	if b.rcodeDB[3] != "NXDOMAIN" {
		t.Errorf("after changing a: b has rcodeDB[3] = %q, want NXDOMAIN", b.rcodeDB[3])
	}
}

func modQstate(qname string) *moduleQstate {
	return newModuleQstate(queryInfo{qnameStr: qname, qtype: RR_TYPE_A, qclass: RR_CLASS_IN}, "192.0.2.1", 5353, 0, "UDP", "192.0.2.2", "em0")
}

func TestGetQNameQstate(t *testing.T) {
	withReturn := func(qname, returned string) *moduleQstate {
		q := modQstate(qname)
		q.returnMsg = &dnsMsg{qinfo: queryInfo{qnameStr: returned}}
		return q
	}
	for _, tc := range []struct {
		name   string
		qstate *moduleQstate
		want   string
	}{
		{"trailing dot dropped, case kept", modQstate("Example.COM."), "Example.COM"},
		{"no trailing dot", modQstate("example.com"), "example.com"},
		{"every trailing dot dropped", modQstate("a.b.c.."), "a.b.c"},
		{"whitespace is not stripped from a usable name", modQstate(" x. "), " x. "},
		{"the query name wins over the reply's", withReturn("Primary.", "Other."), "Primary"},
		{"empty query name falls back to the reply's", withReturn("", "Back.Example."), "Back.Example"},
		{"blank query name falls back to the reply's", withReturn("   ", "Back.Example."), "Back.Example"},
		{"empty everywhere", withReturn("", ""), "Unknown"},
		{"empty with no reply", modQstate(""), "Unknown"},
		{"the root", modQstate("."), "Unknown"},
		{"no qstate", nil, "Unknown"},
	} {
		if got := getQNameQstate(tc.qstate); got != tc.want {
			t.Errorf("%s: getQNameQstate = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestGetQIpAndIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name     string
		qstate   *moduleQstate
		wantAddr string
	}{
		{"an IPv4 client", modQstate("x."), "192.0.2.1"},
		{"an IPv6 client", newModuleQstate(queryInfo{qnameStr: "x."}, "2001:db8::7", 1, 0, "TCP", "", ""), "2001:db8::7"},
		{"no client address", newModuleQstate(queryInfo{qnameStr: "x."}, "", 0, 0, "UDP", "", ""), "Unknown"},
		{"no qstate", nil, "Unknown"},
	} {
		if got := getQIp(tc.qstate); got != tc.wantAddr {
			t.Errorf("%s: getQIp = %q, want %q", tc.name, got, tc.wantAddr)
		}
	}
	if isUnknown("") != "Unknown" || isUnknown("x") != "x" {
		t.Errorf("isUnknown(\"\"), isUnknown(\"x\") = (%q, %q), want (Unknown, x)", isUnknown(""), isUnknown("x"))
	}
}

// pfb_unbound.py 8286-8316: NEW and PASS wait for the module chain, MODDONE finishes, anything else is an error.
func TestPfbUnboundOperateEvents(t *testing.T) {
	logs := modCaptureLog(t)
	m := modMust(t, t.TempDir())
	for _, tc := range []struct {
		name         string
		event, id    int
		wantState    int
		wantBadEvent bool
	}{
		{"NEW", MODULE_EVENT_NEW, 0, MODULE_WAIT_MODULE, false},
		{"PASS", MODULE_EVENT_PASS, 0, MODULE_WAIT_MODULE, false},
		{"NEW in another module slot", MODULE_EVENT_NEW, 3, MODULE_WAIT_MODULE, false},
		{"MODDONE", MODULE_EVENT_MODDONE, 0, MODULE_FINISHED, false},
		{"MODDONE in another module slot", MODULE_EVENT_MODDONE, 7, MODULE_FINISHED, false},
		{"event 9", 9, 0, MODULE_ERROR, true},
		{"event 2", 2, 0, MODULE_ERROR, true},
		{"event 6", 6, 4, MODULE_ERROR, true},
		{"a negative event", -1, 0, MODULE_ERROR, true},
	} {
		logs.Reset()
		qstate := modQstate("Example.COM.")
		if !m.operate(tc.id, tc.event, qstate, nil) {
			t.Errorf("%s: operate returned false, want true", tc.name)
		}
		var want [16]int
		want[tc.id] = tc.wantState
		if qstate.extState != want {
			t.Errorf("%s: extState = %v, want %v: only slot %d changes", tc.name, qstate.extState, want, tc.id)
		}
		if qstate.returnMsg != nil || qstate.returnRcode != RCODE_NOERROR || qstate.noCacheStore != 0 {
			t.Errorf("%s: (returnMsg, returnRcode, noCacheStore) = (%v, %d, %d), want the qstate's reply untouched", tc.name, qstate.returnMsg, qstate.returnRcode, qstate.noCacheStore)
		}
		wantLog := ""
		if tc.wantBadEvent {
			wantLog = "pfb_dns_proxy error: [pfBlockerNG]: BAD event\n"
		}
		if logs.String() != wantLog {
			t.Errorf("%s: log = %q, want %q", tc.name, logs.String(), wantLog)
		}
	}
}
