package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// statsFill adds n detail rows of count 0 to the detail table of the database at path ("dnsbl" or "resolver"), each under its own
// qtype label TYPE<first>, TYPE<first+1>, ...
func statsFill(t *testing.T, path, database string, first, n int) {
	t.Helper()
	insert := "INSERT INTO dns_metric_queries (qtype, count) SELECT 'TYPE' || value, 0 FROM n"
	if database == "dnsbl" {
		insert = "INSERT INTO dns_metric_blocks (owner, origin, groupname, qtype, count) SELECT 'DNSBL_Ads', 'custom', 'DNSBL_Ads', 'TYPE' || value, 0 FROM n"
	}
	statsDB(t, path, fmt.Sprintf("WITH RECURSIVE n(value) AS (SELECT %d UNION ALL SELECT value + 1 FROM n WHERE value < %d) %s", first, first+n-1, insert))
}

// Scenario: the metrics job reads every detail row of a source in one call, and a detail table grows with every query type,
// listener and client counted. Given a detail table of 20000 rows, the detail read carries all of them; given one row more, that
// read is unavailable and names the table, while the read without detail and the other database's detail read still answer.
func TestADetailReadHoldsAtMostTwentyThousandRowsPerSource(t *testing.T) {
	for _, tc := range []struct {
		database, method, other, table string
	}{
		{"dnsbl", "GetDNSBLStats", "GetResolverStats", "dns_metric_blocks"},
		{"resolver", "GetResolverStats", "GetDNSBLStats", "dns_metric_queries"},
	} {
		t.Run(tc.database, func(t *testing.T) {
			h, s := statsHost(t, true)
			path := map[string]string{"dnsbl": s.dnsbl, "resolver": s.resolver}[tc.database]
			statsFill(t, path, tc.database, 1, 19999) // the seeded row makes 20000

			var full struct {
				Detail []map[string]any `json:"detail"`
			}
			if r := h.post("/v1/"+tc.method, `{"detail": true}`); r.status != 200 || json.Unmarshal(r.body, &full) != nil || len(full.Detail) != 20000 {
				t.Fatalf("%s with detail over 20000 rows = %d, %d rows, want 200 with all 20000", tc.method, r.status, len(full.Detail))
			}

			statsFill(t, path, tc.database, 20000, 1)
			r := h.post("/v1/"+tc.method, `{"detail": true}`)
			wantError(t, r, 503, codeUnavailable)
			if !strings.Contains(string(r.body), tc.table) || !strings.Contains(string(r.body), "20000") {
				t.Errorf("%s with detail over 20001 rows: %s, want a message naming %s and the limit 20000", tc.method, r.body, tc.table)
			}
			if r := h.post("/v1/"+tc.method, `{}`); r.status != 200 {
				t.Errorf("%s without detail over 20001 rows = %d %s, want 200", tc.method, r.status, r.body)
			}
			if r := h.post("/v1/"+tc.other, `{"detail": true}`); r.status != 200 {
				t.Errorf("%s with detail beside the full %s = %d %s, want 200", tc.other, tc.table, r.status, r.body)
			}
		})
	}
}

// Scenario: Core's own metrics answer reads the same detail tables. Given a detail table past the row limit, only its source is
// down, its families are gone, and every other line stays as it was.
func TestAMetricsSourcePastTheDetailRowLimitIsDownAlone(t *testing.T) {
	for _, tc := range []struct {
		database, source string
		gone             []string
	}{
		{"dnsbl", "dnsbl_db", []string{"pfblockerng_dnsbl_blocked_queries_total", "pfblockerng_dnsbl_group_entries"}},
		{"resolver", "resolver_db", []string{"pfblockerng_dnsbl_resolver_queries_total"}},
	} {
		t.Run(tc.database, func(t *testing.T) {
			b := newMetricsBox(t)
			before := b.scrape()
			want := []string{}
			for _, l := range before {
				if l == `pfblockerng_metrics_source_up{source="`+tc.source+`"} 1` {
					l = strings.TrimSuffix(l, "1") + "0"
				}
				gone := false
				for _, prefix := range tc.gone {
					gone = gone || strings.HasPrefix(l, prefix)
				}
				if !gone {
					want = append(want, l)
				}
			}
			if len(want) == len(before) {
				t.Fatalf("the families %v were not there before", tc.gone)
			}
			statsFill(t, map[string]string{"dnsbl": b.stats.dnsbl, "resolver": b.stats.resolver}[tc.database], tc.database, 1, 20000)
			sameLines(t, b.scrape(), want...)
		})
	}
}
