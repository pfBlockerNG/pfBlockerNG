package main

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/metrics"
)

type statRow = map[string]any

// validDNSBL is statistics that are valid: two owners' counts in two groups, with details.
func validDNSBL() dnsblStats {
	return dnsblStats{
		Groups: []statRow{{"groupname": "Ads", "entries": int64(9), "counter": int64(10)}, {"groupname": "Off", "entries": "disabled", "counter": int64(1)}},
		Owners: []statRow{{"owner": "one", "origin": "custom", "epoch": statsEpoch}, {"owner": "one", "origin": "builtin", "epoch": statsEpoch}},
		Totals: []statRow{{"owner": "one", "origin": "custom", "groupname": "Ads", "count": int64(6)}, {"owner": "one", "origin": "builtin", "groupname": "Ads", "count": int64(4)}},
		Detail: []statRow{statDetailRow(nil), statDetailRow(statRow{"client_ip": "198.51.100.8", "count": int64(3)})},
	}
}

// statDetailRow is a detail of three blocked queries with over's columns in place of its own.
func statDetailRow(over statRow) statRow {
	row := statRow{"owner": "one", "origin": "custom", "groupname": "Ads", "qtype": "A", "transport": "UDP", "listener_ip": "192.0.2.1",
		"listener_interface": "LAN", "client_ip": "198.51.100.7", "count": int64(3)}
	maps.Copy(row, over)
	return row
}

// Scenario (#4974): the rows are what pfb_metrics_collect() makes of them: a group that is off has no entries, entries that are no
// number are 0, a repeated group keeps its last row, and bytes that are not UTF-8 read as the statistics methods send them.
func TestDNSBLSeriesOfValidRows(t *testing.T) {
	t.Parallel()
	st := validDNSBL()
	st.Groups = append(st.Groups, statRow{"groupname": "Ads", "entries": "soon", "counter": int64(12)}, statRow{"groupname": "b\xffd", "entries": 2.9, "counter": int64(0)},
		statRow{"groupname": nil, "entries": nil, "counter": int64(0)})
	groups, totals, details, err := dnsblSeries(st)
	if err != nil {
		t.Fatal(err)
	}
	wantGroups := []metrics.Group{{Group: "Ads", Entries: new(int64), Counter: 12}, {Group: "Off", Counter: 1}, {Group: "b\uFFFDd", Entries: new(int64(2))}, {Entries: new(int64)}}
	if !reflect.DeepEqual(groups, wantGroups) {
		t.Errorf("groups %+v, want %+v", groups, wantGroups)
	}
	if want := []metrics.Total{{Group: "Ads", Origin: "custom", Count: 6}, {Group: "Ads", Origin: "builtin", Count: 4}}; !slices.Equal(totals, want) {
		t.Errorf("totals %+v, want %+v", totals, want)
	}
	d := metrics.Detail{Group: "Ads", Origin: "custom", QType: "A", Transport: "UDP", ListenerIP: "192.0.2.1", ListenerInterface: "LAN", ClientIP: "198.51.100.7", Count: 3}
	e := d
	e.ClientIP = "198.51.100.8"
	if !slices.Equal(details, []metrics.Detail{d, e}) {
		t.Errorf("details %+v, want %+v and %+v", details, d, e)
	}
}

// Scenario (#4974): one row that pfb_metrics_collect() refuses fails the whole source.
func TestDNSBLSeriesRefusesRowsThatAreNotValid(t *testing.T) {
	t.Parallel()
	for name, spoil := range map[string]func(*dnsblStats){
		"a negative counter":        func(st *dnsblStats) { st.Groups[1]["counter"] = int64(-1) },
		"a counter that is NULL":    func(st *dnsblStats) { st.Groups[1]["counter"] = nil },
		"a counter that is a float": func(st *dnsblStats) { st.Groups[1]["counter"] = 1.5 },
		"a group that is a number":  func(st *dnsblStats) { st.Groups[1]["groupname"] = int64(3) },
		"an owner without a name": func(st *dnsblStats) {
			st.Owners = append(st.Owners, statRow{"owner": "", "origin": "custom", "epoch": statsEpoch})
		},
		"an owner of an unknown origin": func(st *dnsblStats) {
			st.Owners = append(st.Owners, statRow{"owner": "two", "origin": "x", "epoch": statsEpoch})
		},
		"an owner with a bad epoch": func(st *dnsblStats) {
			st.Owners = append(st.Owners, statRow{"owner": "two", "origin": "custom", "epoch": "E"})
		},
		"an owner twice":           func(st *dnsblStats) { st.Owners = append(st.Owners, st.Owners[0]) },
		"a total without an owner": func(st *dnsblStats) { st.Owners = st.Owners[:1] },
		"a total without a group":  func(st *dnsblStats) { st.Totals[1]["groupname"] = "Gone" },
		"a total twice": func(st *dnsblStats) {
			st.Totals[1] = statRow{"owner": "one", "origin": "custom", "groupname": "Ads", "count": int64(1)}
		},
		"totals above the group's counter": func(st *dnsblStats) { st.Totals[1]["count"] = int64(5) },
		"a detail without a total":         func(st *dnsblStats) { st.Detail[0]["groupname"] = "Off" },
		"a detail twice":                   func(st *dnsblStats) { st.Detail = append(st.Detail, statDetailRow(statRow{"count": int64(0)})) },
		"details above the owner's total":  func(st *dnsblStats) { st.Detail[0]["count"] = int64(4) },
	} {
		st := validDNSBL()
		spoil(&st)
		if _, _, _, err := dnsblSeries(st); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// Scenario (#4974): the labels of a detail that are taken, and the form an address then has.
func TestStatDetailsLabels(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		over  statRow
		taken bool
	}{
		{nil, true},
		{statRow{"qtype": "TYPE65535"}, true}, {statRow{"qtype": "TYPE0"}, true}, {statRow{"qtype": "NSEC3-X"}, true},
		{statRow{"qtype": "TYPE65536"}, false}, {statRow{"qtype": "TYPE"}, false}, {statRow{"qtype": "TYPEX"}, false},
		{statRow{"qtype": "a"}, false}, {statRow{"qtype": ""}, false}, {statRow{"qtype": nil}, false}, {statRow{"qtype": "A\n"}, false},
		{statRow{"qtype": "ABCDEFGHIJKLMNOPQ"}, false},
		{statRow{"transport": ""}, true}, {statRow{"transport": "DoQ"}, true}, {statRow{"transport": "udp"}, false}, {statRow{"transport": nil}, false},
		{statRow{"listener_ip": nil, "listener_interface": nil, "client_ip": nil}, true},
		{statRow{"listener_ip": ""}, false}, // an interface without its address
		{statRow{"listener_ip": "0.0.0.0"}, false}, {statRow{"client_ip": "::"}, false}, {statRow{"client_ip": "::ffff:0.0.0.0"}, false},
		{statRow{"client_ip": "fe80::1%em0"}, false}, {statRow{"client_ip": "198.51.100.07"}, false}, {statRow{"client_ip": int64(1)}, false},
		{statRow{"listener_interface": "Län \"\\"}, true}, {statRow{"listener_interface": "a\nb"}, false}, {statRow{"listener_interface": "a\u200fb"}, false},
		{statRow{"listener_interface": "a\u2028b"}, false},
	} {
		if _, err := statDetail(statDetailRow(tc.over)); (err == nil) != tc.taken {
			t.Errorf("%v: error %v, want taken %v", tc.over, err, tc.taken)
		}
	}
	d, err := statDetail(statDetailRow(statRow{"client_ip": "2001:DB8:0::1"}))
	if err != nil || d.ClientIP != "2001:db8::1" {
		t.Errorf("client %q, %v; want its canonical form", d.ClientIP, err)
	}
}

// Scenario (#4974): the Resolver's count is one row or none, never less than its details.
func TestResolverSeries(t *testing.T) {
	t.Parallel()
	row := func(total, queries any) statRow { return statRow{"totalqueries": total, "queries": queries} }
	detail := func(n int64) []statRow {
		r := statDetailRow(statRow{"count": n})
		for _, column := range []string{"owner", "origin", "groupname"} {
			delete(r, column)
		}
		return []statRow{r}
	}
	const most = int64(1<<63 - 1)
	for _, tc := range []struct {
		name  string
		st    resolverStats
		total uint64
		taken bool
	}{
		{"nothing counted", resolverStats{}, 0, true},
		{"one row", resolverStats{Resolver: []statRow{row(int64(40), int64(2))}, Detail: detail(42)}, 42, true},
		{"the largest counts", resolverStats{Resolver: []statRow{row(most, most)}}, 1<<64 - 2, true},
		{"two rows", resolverStats{Resolver: []statRow{row(int64(1), int64(0)), row(int64(1), int64(0))}}, 0, false},
		{"details without a count", resolverStats{Detail: detail(1)}, 0, false},
		{"details above the count", resolverStats{Resolver: []statRow{row(int64(40), int64(1))}, Detail: detail(42)}, 0, false},
		{"a count that is NULL", resolverStats{Resolver: []statRow{row(nil, int64(1))}}, 0, false},
	} {
		total, details, err := resolverSeries(tc.st)
		if (err == nil) != tc.taken {
			t.Errorf("%s: error %v, want taken %v", tc.name, err, tc.taken)
			continue
		}
		if tc.taken && (len(details) != len(tc.st.Detail) || (total == nil) != (tc.st.Resolver == nil) || total != nil && *total != tc.total) {
			t.Errorf("%s: total %v, details %v", tc.name, total, details)
		}
	}
}
