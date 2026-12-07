package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	statsEpoch      = "0123456789abcdef0123456789abcdef"
	statsOwnerEpoch = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// statsSchema is the decider's schema of the two databases (decider/pfb_unbound_sqlite.go), with pfBlockerNG's lastclear table.
var statsSchema = map[string][]string{
	"dnsbl": {
		"CREATE TABLE dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER )",
		"CREATE TABLE dns_metric_blocks (owner TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL DEFAULT '', groupname TEXT NOT NULL DEFAULT '', " +
			"qtype TEXT NOT NULL DEFAULT '', transport TEXT NOT NULL DEFAULT '', listener_ip TEXT NOT NULL DEFAULT '', listener_interface TEXT NOT NULL DEFAULT '', " +
			"client_ip TEXT NOT NULL DEFAULT '', count INTEGER NOT NULL, PRIMARY KEY(owner,origin,groupname,qtype,transport,listener_ip,listener_interface,client_ip))",
		"CREATE TABLE dns_metric_totals (owner TEXT NOT NULL, origin TEXT NOT NULL, groupname TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(owner, origin, groupname))",
		"CREATE TABLE dnsbl_group_epochs (owner TEXT NOT NULL, origin TEXT NOT NULL, epoch TEXT NOT NULL, PRIMARY KEY(owner, origin))",
		"CREATE TABLE dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER NOT NULL, epoch TEXT NOT NULL)",
		"INSERT INTO dnsbl VALUES ('Upstream', '2026-12-01 10:00:00', 0, 4), ('DNSBL_Ads', '2026-12-01 10:00:00', 120, 7), ('DNSBL_Off', '', 'disabled', 0)",
		"INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_Ads', 'custom', '" + statsOwnerEpoch + "')",
		"INSERT INTO dns_metric_totals VALUES ('DNSBL_Ads', 'custom', 'DNSBL_Ads', 5)",
		"INSERT INTO dns_metric_blocks VALUES ('DNSBL_Ads', 'custom', 'DNSBL_Ads', 'A', 'UDP', '192.0.2.1', 'lan', '198.51.100.7', 3)",
		"INSERT INTO dns_metric_settings VALUES (0, 0, '" + statsEpoch + "')",
	},
	"resolver": {
		"CREATE TABLE resolver (row integer, totalqueries integer, queries integer)",
		"CREATE TABLE dns_metric_queries (qtype TEXT NOT NULL DEFAULT '', transport TEXT NOT NULL DEFAULT '', listener_ip TEXT NOT NULL DEFAULT '', " +
			"listener_interface TEXT NOT NULL DEFAULT '', client_ip TEXT NOT NULL DEFAULT '', count INTEGER NOT NULL, " +
			"PRIMARY KEY(qtype,transport,listener_ip,listener_interface,client_ip))",
		"CREATE TABLE dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER NOT NULL, epoch TEXT NOT NULL)",
		"CREATE TABLE lastclear ( row INTEGER, lastipclear TEXT, lastdnsblclear TEXT )",
		"INSERT INTO resolver VALUES (0, 40, 2)",
		"INSERT INTO dns_metric_queries VALUES ('AAAA', 'DoT', '192.0.2.1', 'lan', '198.51.100.7', 9)",
		"INSERT INTO dns_metric_settings VALUES (0, 0, '" + statsEpoch + "')",
		"INSERT INTO lastclear VALUES (0, '2026-11-30 00:00:00', 'Unknown')",
	},
}

// statsDB runs statements against the database at path (created when absent) and returns the value the last one selects, if any.
func statsDB(t *testing.T, path string, statements ...string) any {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var last any
	for _, s := range statements {
		if rows, err := db.Query(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		} else {
			if rows.Next() {
				if err := rows.Scan(&last); err != nil {
					t.Fatal(err)
				}
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
	}
	if b, ok := last.([]byte); ok {
		last = string(b)
	}
	return last
}

// statsHost serves the statistics methods over the databases of a fresh folder, seeded with the schema above when seed is set.
func statsHost(t *testing.T, seed bool) (*harness, *dnsStats) {
	t.Helper()
	s := newDNSStats(t.TempDir(), func() *time.Location { return time.FixedZone("host", 2*3600) })
	s.now = func() time.Time { return time.Date(2026, 12, 7, 22, 30, 5, 0, time.UTC) }
	if seed {
		statsDB(t, s.dnsbl, statsSchema["dnsbl"]...)
		statsDB(t, s.resolver, statsSchema["resolver"]...)
	}
	return start(t, func(o *options) { s.wrap(o.methods) }, nil), s
}

// Scenario (#4449): the DNSBL snapshot carries the rows of each table as the decider stored them, and the client epoch only while
// the database grants client addresses.
func TestGetDNSBLStatsCarriesTheRowsAndTheClientEpochOnlyUnderTheOptIn(t *testing.T) {
	h, s := statsHost(t, true)
	wantJSON(t, h.post("/v1/GetDNSBLStats", `{"detail": true}`), 200, `{
		"groups": [
			{"groupname": "Upstream", "timestamp": "2026-12-01 10:00:00", "entries": 0, "counter": 4},
			{"groupname": "DNSBL_Ads", "timestamp": "2026-12-01 10:00:00", "entries": 120, "counter": 7},
			{"groupname": "DNSBL_Off", "timestamp": "", "entries": "disabled", "counter": 0}],
		"totals": [{"owner": "DNSBL_Ads", "origin": "custom", "groupname": "DNSBL_Ads", "count": 5}],
		"owners": [{"owner": "DNSBL_Ads", "origin": "custom", "epoch": "`+statsOwnerEpoch+`"}],
		"detail": [{"owner": "DNSBL_Ads", "origin": "custom", "groupname": "DNSBL_Ads", "qtype": "A", "transport": "UDP",
			"listener_ip": "192.0.2.1", "listener_interface": "lan", "client_ip": "198.51.100.7", "count": 3}],
		"clientEpoch": ""}`)

	statsDB(t, s.dnsbl, "UPDATE dns_metric_settings SET client_ip = 1")
	var got dnsblStats
	if r := h.post("/v1/GetDNSBLStats", `{"detail": true}`); r.status != 200 || json.Unmarshal(r.body, &got) != nil || got.ClientEpoch != statsEpoch {
		t.Errorf("opted in: GetDNSBLStats = %d %s, want clientEpoch %q", r.status, r.body, statsEpoch)
	}
}

// Scenario (#4449): the Resolver snapshot carries row 0's counts, the details, both clear stamps and the client epoch.
func TestGetResolverStatsCarriesTheCountsTheDetailsAndTheClearStamps(t *testing.T) {
	h, s := statsHost(t, true)
	statsDB(t, s.resolver, "UPDATE dns_metric_settings SET client_ip = 1", "INSERT INTO resolver VALUES (1, 999, 999)")
	wantJSON(t, h.post("/v1/GetResolverStats", `{"detail": true}`), 200, `{
		"resolver": [{"totalqueries": 40, "queries": 2}],
		"detail": [{"qtype": "AAAA", "transport": "DoT", "listener_ip": "192.0.2.1", "listener_interface": "lan", "client_ip": "198.51.100.7", "count": 9}],
		"lastClear": {"ip": "2026-11-30 00:00:00", "dnsbl": "Unknown"},
		"clientEpoch": "`+statsEpoch+`"}`)
}

// Scenario (#4449): databases the decider has not created yet read as empty, and reading them creates nothing.
func TestStatsOfDatabasesNotYetCreatedAreEmptyAndStayAbsent(t *testing.T) {
	h, s := statsHost(t, false)
	wantJSON(t, h.post("/v1/GetDNSBLStats", `{}`), 200, `{"groups": [], "totals": [], "owners": [], "detail": [], "clientEpoch": ""}`)
	wantJSON(t, h.post("/v1/GetResolverStats", `{}`), 200, `{"resolver": [], "detail": [], "lastClear": {"ip": "", "dnsbl": ""}, "clientEpoch": ""}`)
	for _, path := range []string{s.dnsbl, s.resolver} {
		if matches, _ := filepath.Glob(path + "*"); len(matches) != 0 {
			t.Errorf("a read created %v", matches)
		}
	}
}

// Scenario (#4449): a client policy that is not one valid row 0 grants nothing: the snapshot is refused, never read as granted.
func TestAnInvalidClientPolicyRefusesTheSnapshot(t *testing.T) {
	for name, statement := range map[string]string{
		"a second row":        "INSERT INTO dns_metric_settings VALUES (1, 1, '" + statsEpoch + "')",
		"an epoch not hex":    "UPDATE dns_metric_settings SET client_ip = 1, epoch = 'not-an-epoch'",
		"a client_ip of 2":    "UPDATE dns_metric_settings SET client_ip = 2",
		"a row other than 0":  "UPDATE dns_metric_settings SET row = 5",
		"client_ip as a text": "UPDATE dns_metric_settings SET client_ip = 'yes'",
	} {
		t.Run(name, func(t *testing.T) {
			h, s := statsHost(t, true)
			statsDB(t, s.dnsbl, statement)
			wantError(t, h.post("/v1/GetDNSBLStats", `{}`), 503, codeUnavailable)
			wantJSON(t, h.post("/v1/GetResolverStats", `{"detail": true}`), 200, `{
				"resolver": [{"totalqueries": 40, "queries": 2}],
				"detail": [{"qtype": "AAAA", "transport": "DoT", "listener_ip": "192.0.2.1", "listener_interface": "lan", "client_ip": "198.51.100.7", "count": 9}],
				"lastClear": {"ip": "2026-11-30 00:00:00", "dnsbl": "Unknown"}, "clientEpoch": ""}`)
		})
	}
}

// Scenario (#4449): the metrics job revalidates the epochs it collected under just before it publishes client addresses. Given both
// databases granting under an epoch, the epochs validate; once the owner turned reporting off or rotated the epoch, they do not.
func TestValidateClientEpochsHoldsOnlyWhileEachDatabaseStillGrantsUnderIt(t *testing.T) {
	h, s := statsHost(t, true)
	both := `{"epochs": {"dnsbl": "` + statsEpoch + `", "resolver": "` + statsEpoch + `"}}`
	wantJSON(t, h.post("/v1/ValidateClientEpochs", both), 200, `{"valid": false}`) // before: neither grants

	statsDB(t, s.dnsbl, "UPDATE dns_metric_settings SET client_ip = 1")
	statsDB(t, s.resolver, "UPDATE dns_metric_settings SET client_ip = 1")
	wantJSON(t, h.post("/v1/ValidateClientEpochs", both), 200, `{"valid": true}`)
	wantJSON(t, h.post("/v1/ValidateClientEpochs", `{"epochs": {"dnsbl": "`+statsOwnerEpoch+`"}}`), 200, `{"valid": false}`)

	statsDB(t, s.resolver, "UPDATE dns_metric_settings SET client_ip = 0") // turned off during collection
	wantJSON(t, h.post("/v1/ValidateClientEpochs", both), 200, `{"valid": false}`)
	wantJSON(t, h.post("/v1/ValidateClientEpochs", `{"epochs": {"dnsbl": "`+statsEpoch+`"}}`), 200, `{"valid": true}`)

	statsDB(t, s.dnsbl, "UPDATE dns_metric_settings SET epoch = '"+statsOwnerEpoch+"'") // rotated: off and on again
	wantJSON(t, h.post("/v1/ValidateClientEpochs", `{"epochs": {"dnsbl": "`+statsEpoch+`"}}`), 200, `{"valid": false}`)
}

func TestValidateClientEpochsRefusesNoEpochAndAnUnknownDatabase(t *testing.T) {
	h, _ := statsHost(t, false)
	wantJSON(t, h.post("/v1/ValidateClientEpochs", `{"epochs": {"dnsbl": "`+statsEpoch+`"}}`), 200, `{"valid": false}`) // no database
	wantError(t, h.post("/v1/ValidateClientEpochs", `{}`), 400, codeInvalidArgument, "epochs")
	wantError(t, h.post("/v1/ValidateClientEpochs", `{"epochs": {}}`), 400, codeInvalidArgument, "epochs")
	wantError(t, h.post("/v1/ValidateClientEpochs", `{"epochs": {"/var/unbound/pfb_py_dnsbl.sqlite": "x"}}`), 400, codeInvalidArgument,
		"epochs./var/unbound/pfb_py_dnsbl.sqlite")
}

// Scenario (#4449): clearing the IP counters stamps the IP clear in the host's zone and leaves every DNS count alone.
func TestClearDNSCountersForIPStampsOnlyTheIPClear(t *testing.T) {
	h, s := statsHost(t, true)
	wantJSON(t, h.post("/v1/ClearDNSCounters", `{"requestId": "ip-1", "ip": true}`), 200, `{}`)
	if got := statsDB(t, s.resolver, "SELECT lastipclear || '|' || lastdnsblclear FROM lastclear WHERE row = 0"); got != "2026-12-08 00:30:05|Unknown" {
		t.Errorf("lastclear = %v, want the IP clear stamped in the host's zone, the DNSBL clear untouched", got)
	}
	if got := statsDB(t, s.dnsbl, "SELECT sum(counter) FROM dnsbl"); got != int64(11) {
		t.Errorf("DNSBL counters = %v, want 11, untouched", got)
	}
	if got := statsDB(t, s.resolver, "SELECT totalqueries + queries FROM resolver"); got != int64(42) {
		t.Errorf("Resolver queries = %v, want 42, untouched", got)
	}
}

// Scenario (#4449): clearing the DNSBL counters zeroes the per-group counters and the Resolver's queries, empties the totals and
// details, and stamps the clear; the group epochs and the client policy stay, so the counting authority is unchanged.
func TestClearDNSCountersForDNSBLClearsEveryCountAndKeepsTheAuthority(t *testing.T) {
	h, s := statsHost(t, true)
	wantJSON(t, h.post("/v1/ClearDNSCounters", `{"requestId": "dnsbl-1", "dnsbl": true}`), 200, `{}`)
	for _, c := range []struct {
		path, query string
		want        any
	}{
		{s.dnsbl, "SELECT sum(counter) FROM dnsbl", int64(0)},
		{s.dnsbl, "SELECT count(*) FROM dnsbl", int64(3)},
		{s.dnsbl, "SELECT (SELECT count(*) FROM dns_metric_totals) + (SELECT count(*) FROM dns_metric_blocks)", int64(0)},
		{s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs", statsOwnerEpoch},
		{s.dnsbl, "SELECT epoch FROM dns_metric_settings", statsEpoch},
		{s.resolver, "SELECT totalqueries + queries FROM resolver", int64(0)},
		{s.resolver, "SELECT count(*) FROM dns_metric_queries", int64(0)},
		{s.resolver, "SELECT lastipclear || '|' || lastdnsblclear FROM lastclear", "2026-11-30 00:00:00|2026-12-08 00:30:05"},
	} {
		if got := statsDB(t, c.path, c.query); got != c.want {
			t.Errorf("%s = %v, want %v", c.query, got, c.want)
		}
	}
}

// Scenario (#4449): on a box whose Resolver database holds no lastclear row yet, a clear still records its stamp.
func TestClearDNSCountersRecordsTheStampWithoutAPriorRow(t *testing.T) {
	h, _ := statsHost(t, false)
	wantJSON(t, h.post("/v1/ClearDNSCounters", `{"requestId": "both-1", "ip": true, "dnsbl": true}`), 200, `{}`)
	wantJSON(t, h.post("/v1/GetResolverStats", `{}`), 200,
		`{"resolver": [], "detail": [], "lastClear": {"ip": "2026-12-08 00:30:05", "dnsbl": "2026-12-08 00:30:05"}, "clientEpoch": ""}`)
}

// Scenario (#4449): a DNSBL clear the database refuses part way changes nothing, and the caller is told.
func TestAClearTheDatabaseRefusesRollsBackAndIsUnavailable(t *testing.T) {
	h, s := statsHost(t, true)
	statsDB(t, s.dnsbl, "CREATE TRIGGER refuse BEFORE DELETE ON dns_metric_totals BEGIN SELECT RAISE(ABORT, 'refuse'); END")
	wantError(t, h.post("/v1/ClearDNSCounters", `{"requestId": "dnsbl-2", "dnsbl": true}`), 503, codeUnavailable)
	if got := statsDB(t, s.dnsbl, "SELECT (SELECT sum(counter) FROM dnsbl) || '|' || (SELECT count(*) FROM dns_metric_blocks)"); got != "11|1" {
		t.Errorf("after the refused clear: counters|details = %v, want 11|1", got)
	}
	if got := statsDB(t, s.resolver, "SELECT lastdnsblclear FROM lastclear"); got != "Unknown" {
		t.Errorf("lastdnsblclear = %v, want Unknown: a refused clear is not stamped", got)
	}
}

func TestClearDNSCountersNeedsSomethingToClear(t *testing.T) {
	h, _ := statsHost(t, true)
	wantError(t, h.post("/v1/ClearDNSCounters", `{"requestId": "none-1"}`), 400, codeInvalidArgument, "ip")
	wantError(t, h.post("/v1/ClearDNSCounters", `{"ip": true}`), 400, codeInvalidArgument, "requestId")
}

// Scenario (#4449): the counters lane clears the statistics of the verbs due itself, before it starts the platform's program
// (pfctl -z and flush_stats) with the same verbs.
func TestTheCountersLaneClearsTheStatisticsBeforeItsProgram(t *testing.T) {
	_, s := statsHost(t, true)
	out := filepath.Join(t.TempDir(), "out")
	clear := s.counters(t.Logf)
	own := func(verbs []string) { // Core's half, noted where the program notes its start
		clear(verbs)
		f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close()
		_, _ = f.WriteString("cleared " + strings.Join(verbs, " ") + "\n")
	}
	l := &lane{name: "counters", path: laneProgram(t, t.TempDir(), "prog", `echo "$*" >> `+out), logf: t.Logf, own: own}
	l.start("cleardnsbl")
	within(t, "the lane to be reaped", idle(l))
	if got := readFile(t, out); got != "cleared cleardnsbl\ncleardnsbl\n" {
		t.Errorf("the lane ran %q, want Core's clear, then the program with the verb cleardnsbl", got)
	}
	if got := statsDB(t, s.resolver, "SELECT lastipclear || '|' || lastdnsblclear FROM lastclear"); got != "2026-11-30 00:00:00|2026-12-08 00:30:05" {
		t.Errorf("lastclear = %v, want only the DNSBL clear stamped", got)
	}
	if got := statsDB(t, s.dnsbl, "SELECT sum(counter) FROM dnsbl"); got != int64(0) {
		t.Errorf("DNSBL counters = %v, want 0", got)
	}

	l.start("clearip")
	within(t, "the lane to be reaped", idle(l))
	if got := statsDB(t, s.resolver, "SELECT lastipclear FROM lastclear"); got != "2026-12-08 00:30:05" {
		t.Errorf("lastipclear = %v, want the IP clear stamped", got)
	}
}
