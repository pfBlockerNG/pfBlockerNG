package main

import (
	"encoding/json"
	"os"
	"testing"
)

// Scenario (#4449): the dashboard reads the statistics on every refresh and shows only the groups, the query count and the clear
// stamps. Given per-client detail tables, a read that does not ask for detail carries none of them: only the metrics job, which
// asks with "detail": true, gets the totals, the owners and the details.
func TestStatsCarryTheDetailTablesOnlyWhenAsked(t *testing.T) {
	h, _ := statsHost(t, true)
	wantJSON(t, h.post("/v1/GetDNSBLStats", `{}`), 200, `{
		"groups": [
			{"groupname": "Upstream", "timestamp": "2026-12-01 10:00:00", "entries": 0, "counter": 4},
			{"groupname": "DNSBL_Ads", "timestamp": "2026-12-01 10:00:00", "entries": 120, "counter": 7},
			{"groupname": "DNSBL_Off", "timestamp": "", "entries": "disabled", "counter": 0}],
		"totals": [], "owners": [], "detail": [], "clientEpoch": ""}`)
	wantJSON(t, h.post("/v1/GetResolverStats", `{}`), 200, `{
		"resolver": [{"totalqueries": 40, "queries": 2}], "detail": [],
		"lastClear": {"ip": "2026-11-30 00:00:00", "dnsbl": "Unknown"}, "clientEpoch": ""}`)

	var dnsbl dnsblStats
	if r := h.post("/v1/GetDNSBLStats", `{"detail": true}`); r.status != 200 || json.Unmarshal(r.body, &dnsbl) != nil ||
		len(dnsbl.Groups) != 3 || len(dnsbl.Totals) != 1 || len(dnsbl.Owners) != 1 || len(dnsbl.Detail) != 1 {
		t.Errorf("GetDNSBLStats with detail = %d %s, want 3 groups and 1 total, owner and detail", r.status, r.body)
	}
	var resolver resolverStats
	if r := h.post("/v1/GetResolverStats", `{"detail": true}`); r.status != 200 || json.Unmarshal(r.body, &resolver) != nil ||
		len(resolver.Resolver) != 1 || len(resolver.Detail) != 1 {
		t.Errorf("GetResolverStats with detail = %d %s, want 1 aggregate and 1 detail", r.status, r.body)
	}
}

// Scenario (#4449): a database the epoch check cannot read is unavailable, as it is to the reads; the metrics job publishes no
// client address either way.
func TestValidateClientEpochsOfAnUnreadableDatabaseIsUnavailable(t *testing.T) {
	h, s := statsHost(t, true)
	if err := os.WriteFile(s.resolver, []byte("not a sqlite database not a sqlite database not a sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantError(t, h.post("/v1/ValidateClientEpochs", `{"epochs": {"resolver": "`+statsEpoch+`"}}`), 503, codeUnavailable)
}

// Scenario (#4449): an empty epoch never validates, though a database that grants nothing names none.
func TestValidateClientEpochsNeverHoldsAnEmptyEpoch(t *testing.T) {
	h, _ := statsHost(t, true)
	wantJSON(t, h.post("/v1/ValidateClientEpochs", `{"epochs": {"dnsbl": "", "resolver": ""}}`), 200, `{"valid": false}`)
}
