package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// saveHost serves the statistics methods over a DNSBL database holding groups A (counter 12, a detail of 3) and B (counter 9, a
// detail of 4), each owned by its custom epoch, as an earlier Update and the decider left them.
func saveHost(t *testing.T) (*harness, *dnsStats) {
	t.Helper()
	h, s := statsHost(t, false)
	statsDB(t, s.dnsbl,
		"CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER)",
		"INSERT INTO dnsbl VALUES ('DNSBL_A', 'old', 5, 12), ('DNSBL_B', 'old', 7, 9)",
		"CREATE TABLE dns_metric_blocks (owner TEXT, origin TEXT, groupname TEXT NOT NULL, qtype TEXT NOT NULL, transport TEXT NOT NULL, "+
			"listener_ip TEXT NOT NULL DEFAULT '', listener_interface TEXT NOT NULL DEFAULT '', client_ip TEXT NOT NULL DEFAULT '', count INTEGER NOT NULL, "+
			"PRIMARY KEY(owner,origin,groupname,qtype,transport,listener_ip,listener_interface,client_ip))",
		"INSERT INTO dns_metric_blocks VALUES ('DNSBL_A', 'custom', 'DNSBL_A', 'A', 'UDP', '192.0.2.1', 'LAN', '198.51.100.1', 3), "+
			"('DNSBL_B', 'custom', 'DNSBL_B', 'AAAA', 'DoH', '::1', 'Localhost', '', 4)",
		"CREATE TABLE dnsbl_group_epochs (owner TEXT, origin TEXT, epoch TEXT NOT NULL, PRIMARY KEY(owner,origin))",
		"INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_A', 'custom', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), ('DNSBL_B', 'custom', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')")
	return h, s
}

// saveBody is a SaveDNSBLStats request: A (5 entries) and B (7), with active and configured as JSON.
func saveBody(id, active, configured string) string {
	return `{"requestId": "` + id + `", "groups": [{"name": "DNSBL_A", "timestamp": "2026-01-01 00:00:00", "entries": "5"}, ` +
		`{"name": "DNSBL_B", "timestamp": "2026-01-01 00:00:00", "entries": "7"}], "active": ` + active + `, "configured": ` + configured + `}`
}

func wantStat(t *testing.T, path, query string, want any) {
	t.Helper()
	if got := statsDB(t, path, query); got != want {
		t.Errorf("%s = %#v, want %#v", query, got, want)
	}
}

// B's history is untouched by whatever happens to A.
func wantBKept(t *testing.T, s *dnsStats) {
	t.Helper()
	wantStat(t, s.dnsbl, "SELECT counter FROM dnsbl WHERE groupname = 'DNSBL_B'", int64(9))
	wantStat(t, s.dnsbl, "SELECT count FROM dns_metric_blocks WHERE groupname = 'DNSBL_B'", int64(4))
	wantStat(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_B' AND origin = 'custom'", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
}

// Scenario (#4449): groups counted before owner epochs existed get one each, stable across saves, and keep their counters.
func TestSaveDNSBLStatsGivesLegacyGroupsStableEpochsAndKeepsTheirCounters(t *testing.T) {
	h, s := saveHost(t)
	statsDB(t, s.dnsbl, "DROP TABLE dnsbl_group_epochs")
	wantJSON(t, h.post("/v1/SaveDNSBLStats", saveBody("legacy-1", `["DNSBL_A", "DNSBL_B"]`, `null`)), 200, `{}`)
	a := statsDB(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_A' AND origin = 'custom'")
	b := statsDB(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_B' AND origin = 'custom'")
	if ea, _ := a.(string); !statsEpochPattern.MatchString(ea) || !statsEpochPattern.MatchString(fmt.Sprint(b)) || a == b {
		t.Errorf("epochs A %v, B %v: want two distinct 32-hex-digit epochs", a, b)
	}
	wantStat(t, s.dnsbl, "SELECT counter FROM dnsbl WHERE groupname = 'DNSBL_A'", int64(12))
	wantStat(t, s.dnsbl, "SELECT group_concat(owner, ',') FROM (SELECT owner FROM dnsbl_group_epochs WHERE origin = 'builtin' ORDER BY owner)",
		"DNSBL_Homoglyph,DNSBL_Homoglyph_Suspect,DNSBL_IDN,DNSBL_Policy,DNSBL_Regex,DNSBL_TLD,DNSBL_TLD_Allow,Upstream")
	wantJSON(t, h.post("/v1/SaveDNSBLStats", saveBody("legacy-2", `["DNSBL_A", "DNSBL_B"]`, `null`)), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_A' AND origin = 'custom'", a)
	wantStat(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_B' AND origin = 'custom'", b)
	wantStat(t, s.dnsbl, "SELECT counter FROM dnsbl WHERE groupname = 'DNSBL_B'", int64(9))
	wantStat(t, s.dnsbl, "SELECT sum(count) FROM dns_metric_blocks", int64(7))
}

// Scenario (#4449, core-api-protocol.md "SaveDNSBLStats"): groups and active are required, so a request without one changes no row.
func TestSaveDNSBLStatsNeedsGroupsAndActive(t *testing.T) {
	h, s := saveHost(t)
	rows := "SELECT group_concat(groupname || '=' || entries, ',') FROM dnsbl"
	before := statsDB(t, s.dnsbl, rows)
	wantError(t, h.post("/v1/SaveDNSBLStats", `{"requestId": "no-groups", "active": ["DNSBL_A"], "configured": null}`), 400, codeInvalidArgument, "groups")
	wantError(t, h.post("/v1/SaveDNSBLStats", `{"requestId": "no-active", "groups": [], "configured": null}`), 400, codeInvalidArgument, "active")
	wantStat(t, s.dnsbl, rows, before)
}

// Scenario (#4449): a disabled group keeps its row, counter, details and epoch, marked disabled; enabled again, it resumes them.
func TestSaveDNSBLStatsKeepsADisabledGroupsHistory(t *testing.T) {
	h, s := saveHost(t)
	wantStat(t, s.dnsbl, "SELECT entries FROM dnsbl WHERE groupname = 'DNSBL_A'", int64(5))
	wantJSON(t, h.post("/v1/SaveDNSBLStats", saveBody("off-1", `["DNSBL_B"]`, `["DNSBL_A", "DNSBL_B"]`)), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT entries || '|' || counter FROM dnsbl WHERE groupname = 'DNSBL_A'", "disabled|12")
	wantStat(t, s.dnsbl, "SELECT count FROM dns_metric_blocks WHERE groupname = 'DNSBL_A'", int64(3))
	wantJSON(t, h.post("/v1/SaveDNSBLStats", saveBody("on-1", `["DNSBL_A", "DNSBL_B"]`, `["DNSBL_A", "DNSBL_B"]`)), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT entries || '|' || counter || '|' || timestamp FROM dnsbl WHERE groupname = 'DNSBL_A'", "5|12|2026-01-01 00:00:00")
	wantStat(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_A'", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	wantBKept(t, s)
}

// Scenario (#4449): a deleted group loses its row, details and epoch; one created again under its name starts fresh.
func TestSaveDNSBLStatsDeletesAGroupConfiguredNoMore(t *testing.T) {
	h, s := saveHost(t)
	wantJSON(t, h.post("/v1/SaveDNSBLStats", saveBody("delete-1", `["DNSBL_B"]`, `["DNSBL_B"]`)), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT (SELECT count(*) FROM dnsbl WHERE groupname = 'DNSBL_A') || '|' || "+
		"(SELECT count(*) FROM dns_metric_blocks WHERE groupname = 'DNSBL_A') || '|' || (SELECT count(*) FROM dnsbl_group_epochs WHERE owner = 'DNSBL_A')", "0|0|0")
	wantBKept(t, s)
	wantJSON(t, h.post("/v1/SaveDNSBLStats", saveBody("recreate-1", `["DNSBL_A", "DNSBL_B"]`, `["DNSBL_A", "DNSBL_B"]`)), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT counter FROM dnsbl WHERE groupname = 'DNSBL_A'", int64(0))
	if got := statsDB(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_A'"); got == nil || got == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Errorf("the recreated group's epoch = %v, want a new one", got)
	}
}

// Scenario (#4449): an unknown configuration (null) proves no deletion: every group keeps its history, and one not active is
// marked disabled.
func TestSaveDNSBLStatsWithAnUnknownConfigurationDeletesNothing(t *testing.T) {
	h, s := saveHost(t)
	wantJSON(t, h.post("/v1/SaveDNSBLStats", `{"requestId": "unknown-1", "groups": [], "active": [], "configured": null}`), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT group_concat(groupname || '=' || entries || '/' || counter, ',') FROM dnsbl", "DNSBL_A=disabled/12,DNSBL_B=disabled/9")
	wantStat(t, s.dnsbl, "SELECT counter FROM dnsbl WHERE groupname = 'DNSBL_A'", int64(12))
	wantStat(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_A'", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	wantBKept(t, s)
}

// Scenario (#4449): with no feed group configured, the feed groups go and every built-in group keeps its history, marked disabled
// while its feature is off (the Upstream row while nothing detects upstream blocks).
func TestSaveDNSBLStatsKeepsTheBuiltInGroupsHistory(t *testing.T) {
	h, s := saveHost(t)
	builtins := []string{"Upstream", "DNSBL_IDN", "DNSBL_Homoglyph", "DNSBL_Homoglyph_Suspect", "DNSBL_TLD_Allow", "DNSBL_Regex", "DNSBL_TLD", "DNSBL_Policy"}
	for _, g := range builtins {
		statsDB(t, s.dnsbl, "INSERT INTO dnsbl VALUES ('"+g+"', 'old', 2, 8)",
			"INSERT INTO dns_metric_blocks (owner, origin, groupname, qtype, transport, count) VALUES ('"+g+"', 'builtin', '"+g+"', 'MX', '', 2)",
			"INSERT INTO dnsbl_group_epochs VALUES ('"+g+"', 'builtin', 'cccccccccccccccccccccccccccccccc')")
	}
	wantJSON(t, h.post("/v1/SaveDNSBLStats", `{"requestId": "empty-1", "groups": [{"name": "DNSBL_Regex", "timestamp": "t", "entries": "2"}], `+
		`"active": ["DNSBL_Regex"], "configured": []}`), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT count(*) FROM dnsbl WHERE groupname IN ('DNSBL_A', 'DNSBL_B')", int64(0))
	for _, g := range builtins {
		want := "disabled|8|2|cccccccccccccccccccccccccccccccc"
		if g == "DNSBL_Regex" {
			want = "2|8|2|cccccccccccccccccccccccccccccccc"
		}
		wantStat(t, s.dnsbl, "SELECT entries || '|' || counter || '|' || (SELECT count FROM dns_metric_blocks WHERE groupname = '"+g+"') || '|' || "+
			"(SELECT epoch FROM dnsbl_group_epochs WHERE owner = '"+g+"' AND origin = 'builtin') FROM dnsbl WHERE groupname = '"+g+"'", want)
	}
}

// Scenario (#4449): only DNSBL_ feed groups are the configuration's: with the configuration unknown, a built-in or an unprefixed
// row gets no custom epoch; with it known, an unprefixed row is never deleted nor rewritten.
func TestSaveDNSBLStatsTreatsOnlyFeedGroupsAsCustom(t *testing.T) {
	h, s := saveHost(t)
	statsDB(t, s.dnsbl, "INSERT INTO dnsbl VALUES ('DNSBL_Regex', 'old', 2, 8), ('Legacy', 'old', 1, 4)")
	wantJSON(t, h.post("/v1/SaveDNSBLStats", saveBody("feed-1", `["DNSBL_A", "DNSBL_B"]`, `null`)), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT group_concat(owner, ',') FROM (SELECT owner FROM dnsbl_group_epochs WHERE origin = 'custom' ORDER BY owner)",
		"DNSBL_A,DNSBL_B")
	wantJSON(t, h.post("/v1/SaveDNSBLStats", saveBody("feed-2", `["DNSBL_A"]`, `["DNSBL_A"]`)), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT group_concat(groupname || '=' || counter, ',') FROM dnsbl WHERE groupname IN ('Legacy', 'DNSBL_B')", "Legacy=4")
	wantStat(t, s.dnsbl, "SELECT timestamp || '|' || entries FROM dnsbl WHERE groupname = 'Legacy'", "old|1")
}

// Scenario (#4449): a custom owner sharing a built-in group's name is deleted alone: the built-in owner and another owner's counts
// on that row stay, and the row's counter loses only what the deleted owners counted, there too (DNSBL_Gone's regex blocks).
func TestSaveDNSBLStatsDeletesOnlyTheDeletedOwnersCounts(t *testing.T) {
	for _, g := range []string{"DNSBL_IDN", "DNSBL_Homoglyph", "DNSBL_Homoglyph_Suspect", "DNSBL_TLD_Allow", "DNSBL_Regex", "DNSBL_TLD", "DNSBL_Policy"} {
		t.Run(g, func(t *testing.T) {
			h, s := statsHost(t, false)
			statsDB(t, s.dnsbl,
				"CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER)",
				"INSERT INTO dnsbl VALUES ('"+g+"', 'old', 2, 20)",
				"CREATE TABLE dnsbl_group_epochs (owner TEXT, origin TEXT, epoch TEXT NOT NULL, PRIMARY KEY(owner,origin))",
				"CREATE TABLE dns_metric_totals (owner TEXT, origin TEXT, groupname TEXT, count INTEGER, PRIMARY KEY(owner,origin,groupname))",
				"CREATE TABLE dns_metric_blocks (owner TEXT, origin TEXT, groupname TEXT, qtype TEXT, transport TEXT, count INTEGER, PRIMARY KEY(owner,origin,groupname,qtype,transport))",
				"INSERT INTO dnsbl_group_epochs VALUES ('"+g+"', 'custom', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), "+
					"('"+g+"', 'builtin', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'), ('DNSBL_Other', 'custom', 'cccccccccccccccccccccccccccccccc'), "+
					"('DNSBL_Gone', 'custom', 'dddddddddddddddddddddddddddddddd')",
				"INSERT INTO dns_metric_totals VALUES ('"+g+"', 'custom', '"+g+"', 3), ('"+g+"', 'builtin', '"+g+"', 4), "+
					"('DNSBL_Other', 'custom', '"+g+"', 3), ('DNSBL_Gone', 'custom', '"+g+"', 5)",
				"INSERT INTO dns_metric_blocks SELECT owner, origin, groupname, 'A', 'UDP', count FROM dns_metric_totals")
			wantJSON(t, h.post("/v1/SaveDNSBLStats", `{"requestId": "owner-1", "groups": [], "active": [], "configured": ["DNSBL_Other"]}`), 200, `{}`)
			wantStat(t, s.dnsbl, "SELECT counter FROM dnsbl WHERE groupname = '"+g+"'", int64(12))
			wantStat(t, s.dnsbl, "SELECT sum(count) FROM dns_metric_totals", int64(7))
			wantStat(t, s.dnsbl, "SELECT sum(count) FROM dns_metric_blocks", int64(7))
			wantStat(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = '"+g+"' AND origin = 'builtin'", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
			wantStat(t, s.dnsbl, "SELECT count(*) FROM dnsbl_group_epochs WHERE owner IN ('"+g+"', 'DNSBL_Gone') AND origin = 'custom'", int64(0))
		})
	}
}

// Scenario (#4449): a save the database refuses part way changes nothing, and the caller is told (the accounting failure that keeps
// the Resolver from reloading).
func TestASaveTheDatabaseRefusesRollsBackAndIsUnavailable(t *testing.T) {
	h, s := saveHost(t)
	statsDB(t, s.dnsbl, "CREATE TRIGGER refuse BEFORE DELETE ON dnsbl_group_epochs WHEN OLD.owner = 'DNSBL_A' BEGIN SELECT RAISE(ABORT, 'refuse'); END")
	wantError(t, h.post("/v1/SaveDNSBLStats", saveBody("refused-1", `["DNSBL_B"]`, `["DNSBL_B"]`)), 503, codeUnavailable)
	wantStat(t, s.dnsbl, "SELECT counter || '|' || entries FROM dnsbl WHERE groupname = 'DNSBL_A'", "12|5")
	wantStat(t, s.dnsbl, "SELECT count FROM dns_metric_blocks WHERE owner = 'DNSBL_A'", int64(3))
	wantStat(t, s.dnsbl, "SELECT epoch FROM dnsbl_group_epochs WHERE owner = 'DNSBL_A' AND origin = 'custom'", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	wantStat(t, s.dnsbl, "SELECT entries FROM dnsbl WHERE groupname = 'DNSBL_B'", int64(7))
	wantBKept(t, s)
}

// Scenario (#4449): the first save of a fresh install creates the database with the rows, and a group not yet counted gets 0.
func TestSaveDNSBLStatsCreatesTheDatabase(t *testing.T) {
	h, s := statsHost(t, false)
	wantJSON(t, h.post("/v1/SaveDNSBLStats", `{"requestId": "fresh-1", "groups": [{"name": "DNSBL_A", "timestamp": "t", "entries": "5"}], `+
		`"active": ["DNSBL_A", "DNSBL_New"], "configured": ["DNSBL_A", "DNSBL_New"]}`), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT group_concat(groupname || '=' || entries || '@' || timestamp, ',') FROM dnsbl", "DNSBL_A=5@t,DNSBL_New=0@2026-12-08 00:30:05")
}

// Scenario (#4449): a database Core creates is in WAL mode, as the PHP that created them before left it, so a reader never
// blocks the writes.
func TestTheDatabasesCoreCreatesAreInWALMode(t *testing.T) {
	h, s := statsHost(t, false)
	wantJSON(t, h.post("/v1/SaveDNSBLStats", `{"requestId": "wal-1", "groups": [], "active": [], "configured": []}`), 200, `{}`)
	wantJSON(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "wal-2", "on": true}`), 200, `{}`)
	for _, path := range []string{s.dnsbl, s.resolver} {
		wantStat(t, path, "PRAGMA journal_mode", "wal")
	}
}

// clientHost serves the statistics methods over both databases, each with client details from two clients and the policy given.
func clientHost(t *testing.T, policy string) (*harness, *dnsStats) {
	t.Helper()
	h, s := statsHost(t, false)
	for path, table := range map[string]string{s.dnsbl: "dns_metric_blocks", s.resolver: "dns_metric_queries"} {
		statsDB(t, path,
			"CREATE TABLE "+table+" (qtype TEXT, transport TEXT, listener_ip TEXT, listener_interface TEXT, client_ip TEXT, count INTEGER)",
			"INSERT INTO "+table+" VALUES ('A','UDP','192.0.2.1','LAN','198.51.100.1',2), ('A','UDP','192.0.2.1','LAN','198.51.100.2',3), "+
				"('A','UDP','192.0.2.2','WAN','198.51.100.1',4), ('A','DoT','192.0.2.1','LAN','198.51.100.1',1)",
			"CREATE TABLE dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER NOT NULL, epoch TEXT NOT NULL)",
			"INSERT INTO dns_metric_settings VALUES (0, "+policy+", '"+statsEpoch+"')")
	}
	return h, s
}

// Scenario (#4449): turning client IPs off sums each database's details over the clients, keeping every other dimension's
// series apart, and revokes under a new epoch.
func TestMetricsClientReconcileOffForgetsTheClientsAndRevokes(t *testing.T) {
	h, s := clientHost(t, "1")
	wantJSON(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "off-1", "on": false}`), 200, `{}`)
	for path, table := range map[string]string{s.dnsbl: "dns_metric_blocks", s.resolver: "dns_metric_queries"} {
		wantStat(t, path, "SELECT group_concat(transport || '/' || listener_ip || '/' || listener_interface || '/' || client_ip || '=' || count, ',') "+
			"FROM (SELECT * FROM "+table+" ORDER BY transport, listener_ip)", "DoT/192.0.2.1/LAN/=1,UDP/192.0.2.1/LAN/=5,UDP/192.0.2.2/WAN/=4")
		wantStat(t, path, "SELECT client_ip FROM dns_metric_settings", int64(0))
		if got := statsDB(t, path, "SELECT epoch FROM dns_metric_settings"); got == statsEpoch {
			t.Errorf("%s: the epoch did not rotate", table)
		}
	}
}

// Scenario (#4449): a database Core cannot reconcile is named, and the one before it stays reconciled (each commits on its own).
func TestMetricsClientReconcileNamesTheDatabaseItCannotReconcile(t *testing.T) {
	h, s := clientHost(t, "1")
	if err := os.WriteFile(s.resolver, []byte(strings.Repeat("not a sqlite database ", 8)), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.post("/v1/MetricsClientReconcile", `{"requestId": "partial-1", "on": false}`)
	wantError(t, r, 503, codeUnavailable)
	if !strings.Contains(string(r.body), "the Resolver statistics: ") {
		t.Errorf("the refusal %s does not name the Resolver statistics", r.body)
	}
	wantStat(t, s.dnsbl, "SELECT count(*) || '|' || sum(count) || '|' || group_concat(client_ip, '') FROM dns_metric_blocks", "3|10|")
}

// Scenario (#4449): a purge the database refuses part way keeps the details and the policy as they were.
func TestMetricsClientReconcileRefusedRollsBack(t *testing.T) {
	h, s := clientHost(t, "1")
	statsDB(t, s.dnsbl, "CREATE TRIGGER refuse BEFORE INSERT ON dns_metric_blocks BEGIN SELECT RAISE(ABORT, 'refuse'); END")
	wantError(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "abort-1", "on": false}`), 503, codeUnavailable)
	wantStat(t, s.dnsbl, "SELECT count(*) || '|' || sum(count) FROM dns_metric_blocks WHERE client_ip <> ''", "4|10")
	wantStat(t, s.dnsbl, "SELECT client_ip || '|' || epoch FROM dns_metric_settings", "1|"+statsEpoch)
}

// Scenario (#4449): on grants in every database, creating a missing one; a database that already grants keeps its epoch, so a
// collection under it still publishes; turning off creates nothing.
func TestMetricsClientReconcileOnGrantsAndKeepsAGrantedEpoch(t *testing.T) {
	h, s := statsHost(t, false)
	wantJSON(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "off-missing", "on": false}`), 200, `{}`)
	for _, path := range []string{s.dnsbl, s.resolver} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("off created %s (%v)", path, err)
		}
	}
	wantJSON(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "on-1", "on": true}`), 200, `{}`)
	epoch := statsDB(t, s.dnsbl, "SELECT epoch FROM dns_metric_settings WHERE client_ip = 1")
	wantStat(t, s.resolver, "SELECT client_ip FROM dns_metric_settings", int64(1))
	wantJSON(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "on-2", "on": true}`), 200, `{}`)
	wantStat(t, s.dnsbl, "SELECT epoch FROM dns_metric_settings", epoch)

	h, s = clientHost(t, "0")
	wantJSON(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "on-3", "on": true}`), 200, `{}`)
	if got := statsDB(t, s.dnsbl, "SELECT client_ip || '|' || (epoch = '"+statsEpoch+"') FROM dns_metric_settings"); got != "1|0" {
		t.Errorf("from off: client_ip|same epoch = %v, want 1|0: a grant after a revocation takes a new epoch", got)
	}
}

// Scenario (#4449): turning client IPs on over a policy Core cannot read (a grant without an epoch, a second row) leaves one valid
// grant, which Core then reads.
func TestMetricsClientReconcileOnRepairsAPolicyCoreCannotRead(t *testing.T) {
	h, s := clientHost(t, "1")
	for _, path := range []string{s.dnsbl, s.resolver} {
		statsDB(t, path, "UPDATE dns_metric_settings SET epoch = ''", "INSERT INTO dns_metric_settings VALUES (1, 0, '"+statsEpoch+"')")
	}
	wantJSON(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "repair-1", "on": true}`), 200, `{}`)
	for _, path := range []string{s.dnsbl, s.resolver} {
		wantStat(t, path, "SELECT count(*) || '|' || min(client_ip) || '|' || (length(min(epoch)) = 32) FROM dns_metric_settings", "1|1|1")
	}
	if got := h.post("/v1/GetDNSBLStats", `{}`); got.status != 200 {
		t.Errorf("GetDNSBLStats after the repair: status %d (body %s)", got.status, got.body)
	}
}

// Scenario (#4449): waitMs bounds the wait for the decider's writer, so a save with a deadline gets its answer inside it. Given a
// writer holding the DNSBL database for 2 s, a 50 ms wait is refused while one beyond the default waits the default out.
func TestMetricsClientReconcileWaitsOnlyAsLongAsAsked(t *testing.T) {
	h, s := clientHost(t, "0")
	statsDB(t, s.dnsbl, "PRAGMA journal_mode=WAL")
	db, err := sql.Open("sqlite3", "file:"+s.dnsbl)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	released := time.AfterFunc(2*time.Second, func() { _, _ = c.ExecContext(context.Background(), "COMMIT") })
	defer released.Stop()
	wantError(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "short", "on": true, "waitMs": 50}`), 503, codeUnavailable)
	wantJSON(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "huge", "on": true, "waitMs": 9223372036854775807}`), 200, `{}`)
}

func TestMetricsClientReconcileNeedsOn(t *testing.T) {
	h, _ := statsHost(t, false)
	wantError(t, h.post("/v1/MetricsClientReconcile", `{"requestId": "none"}`), 400, codeInvalidArgument, "on")
	wantError(t, h.post("/v1/MetricsClientReconcile", `{"on": true}`), 400, codeInvalidArgument, "requestId")
}

// callingBackend is a settings adapter that, while Core waits on its write, calls Core as the pfSense adapter does for a client-IP
// change (pfb_metrics_client_save()); during's error fails the write.
type callingBackend struct {
	settings.Backend
	during func(context.Context) error
}

func (b callingBackend) Write(ctx context.Context, expected uint64, values map[string]map[string]any, renamed settings.Renamed) (uint64, error) {
	if err := b.during(ctx); err != nil {
		return 0, err
	}
	return b.Backend.Write(ctx, expected, values, renamed)
}

// Scenario (#4449, core-api-protocol.md "SaveSettings"): the settings adapter may call Core's DNS statistics methods while Core
// waits on it. They share no lock with the settings store, so SaveSettings answers, and the reconcile its adapter asked for ran.
func TestTheSettingsAdapterCanCallTheStatisticsMethodsWhileCoreWaitsOnIt(t *testing.T) {
	_, dir := adapterStore(t, adapterReads, adapterWrites)
	var h *harness
	reconciled := make(chan int, 1)
	backend := callingBackend{Backend: &settings.AdapterBackend{Path: filepath.Join(dir, "adapter.sh"), ReadTimeout: time.Minute,
		WriteTimeout: time.Minute}, during: func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pfb-core/v1/MetricsClientReconcile",
			strings.NewReader(`{"requestId": "during-save", "on": true}`))
		if err != nil {
			return err
		}
		resp, err := h.client.Do(req)
		if err != nil {
			return err
		}
		reconciled <- resp.StatusCode
		return resp.Body.Close()
	}}
	store, err := settings.Load(backend, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	s := newDNSStats(t.TempDir(), func() *time.Location { return time.UTC })
	h = start(t, func(o *options) {
		s.wrap(o.methods)
		for name, m := range settingsMethods(store) {
			o.methods[name] = m
		}
	}, nil)

	if r := h.post("/v1/SaveSettings", saveParams); r.status != 200 {
		t.Fatalf("SaveSettings = %d %s, want 200", r.status, r.body)
	}
	select {
	case got := <-reconciled:
		if got != 200 {
			t.Errorf("MetricsClientReconcile from the adapter = %d, want 200", got)
		}
	default:
		t.Fatal("the adapter never called Core")
	}
	wantStat(t, s.dnsbl, "SELECT client_ip FROM dns_metric_settings", int64(1))
}
