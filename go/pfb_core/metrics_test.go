package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/metrics"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/scheduler"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// metricsNow is the clock of the bouncer's status in these tests.
var metricsNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// statusBouncer is a bouncer that only has a status.
type statusBouncer struct {
	*fakeBouncer
	status *crowdsec.Status
}

func (b statusBouncer) Status() *crowdsec.Status { return b.status }

// metricsBox is every source of GetMetrics in temporary folders: two sets and an aggregate, an Outpost that counts them, the
// seeded statistics databases, three feeds and the state of five, an Update's record, and a CrowdSec bouncer.
type metricsBox struct {
	*coreMetrics
	t        *testing.T
	backend  *csBackend
	bouncer  *crowdsec.Status
	counters atomic.Pointer[link.TablesAnswer]
	asked    atomic.Int32 // the requests the Outpost got
}

func newMetricsBox(t *testing.T) *metricsBox {
	t.Helper()
	dir := t.TempDir()
	feeds := func(names ...string) (feeds []any) {
		for _, name := range names {
			feeds = append(feeds, map[string]any{"id": feedID(name), "name": name, "updateFrequency": "01hour", "url": "https://example.org/" + name})
		}
		return feeds
	}
	entry := func(feed string, enabled bool) map[string]any {
		return map[string]any{"ref": feedID(feed), "enabled": enabled}
	}
	group := func(name, action string, entries ...any) map[string]any {
		return map[string]any{"name": name, "action": action, "entries": entries}
	}
	b := &metricsBox{t: t, backend: &csBackend{values: map[string]map[string]any{
		"dns":          {"pfbDnsEnabled": true},
		"policy/dnsbl": {"enabled": true},
		"maintenance":  {"enabled": true},
		"crowdsec":     {"enabled": true, "apiKey": "key", "lapiUrl": "http://127.0.0.1:8080"},
		"spoa":         {"enabled": true},
		"schedule":     {"scheduledUpdates": true},
		"feeds/ipv4": {"feeds": feeds("On", "Off", "InClosed"),
			"groups": []any{group("Abuse", "Deny_Inbound", entry("On", true), entry("Off", false)), group("Closed", "Disabled", entry("InClosed", true))}},
		"feeds/dnsbl": {"feeds": feeds("Ads", "Never"), "groups": []any{group("Ads", "unbound", entry("Ads", true), entry("Never", true))}},
	}}}
	store, err := settings.Load(b.backend, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"schedule_state.json": `{"schema":1,"items":{"ipv4:` + feedID("On") + `":{"last_successful_check":1700000001},` +
			`"ipv4:` + feedID("Off") + `":{"last_successful_check":1700000002},
			"ipv4:` + feedID("InClosed") + `":{"last_successful_check":1700000003},"ipv4:` + feedID("OldName") + `":{"last_successful_check":1700000004},
			"dnsbl:` + feedID("Ads") + `":{"last_successful_check":1700000005},"extra:dcc":{"last_successful_check":1700000006}}}`,
		"updater.json": `{"pendingFeeds":[],"lastStart":1700000200,"lastEnd":1700000100,"openFailures":[{"facility":"ip","item":"ip-set/Abuse/ipv4","stage":"download"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rs := resources.Open(filepath.Join(dir, "store"))
	for id, members := range map[string][]string{"ip-set/Abuse/ipv4": {"192.0.2.1", "192.0.2.2"}, "ip-set/Empty/ipv6": {}, "ip-aggregate/deny/ipv4": {"192.0.2.1"}} {
		if _, err := rs.Publish(id, members, nil); err != nil {
			t.Fatal(err)
		}
	}
	stats := newDNSStats(dir, nil)
	statsDB(t, stats.dnsbl, statsSchema["dnsbl"]...)
	statsDB(t, stats.resolver, statsSchema["resolver"]...)
	b.counters.Store(&link.TablesAnswer{SetCounters: map[string]link.RuleCounters{"pfB_Abuse_v4": {Packets: 1<<64 - 1, Bytes: 9},
		"pfB_Deny_Aggregated_v4": {Packets: 5}, "pfB_DNSBLIP_v6": {}}})
	process.SetLink(linktest.Outpost(t, func(j link.Job, ctrl *net.UnixConn, _ []*os.File) link.Outcome {
		if j.Name != link.Tables || !slices.Equal(j.Args, []string{"set-counters"}) {
			t.Errorf("the Outpost was asked for %s %v", j.Name, j.Args)
		}
		b.asked.Add(1)
		_ = link.WriteTables(ctrl, *b.counters.Load())
		return link.Outcome{}
	}, nil))
	t.Cleanup(func() { process.SetLink(nil) })
	b.bouncer = &crowdsec.Status{UpdateFrequencySeconds: 10, UpdatedAt: metricsNow.Unix() - 30, LAPIRequests: 12,
		Dropped: map[string]crowdsec.RuleCounters{"ipv4": {Packets: 3, Bytes: 180}, "ipv6": {}}}
	spoa := newSPOAEngine(t.Context(), dir, store, nil)
	spoa.listen = "127.0.0.1:9000"
	b.coreMetrics = &coreMetrics{ctx: t.Context(), settings: store, stateDir: dir, resources: rs, stats: stats,
		sched:   scheduler.New(scheduler.Config{Model: scheduleModel(store), StatePath: filepath.Join(dir, "schedule_state.json"), Loc: time.UTC}),
		dns:     &pfbDNS{gateway: dns.NewGateway(dns.Paths{}, nil, nil, nil, nil, nil, t.Logf)},
		bouncer: &crowdSecHost{settings: store, running: statusBouncer{status: b.bouncer}}, spoa: spoa,
		now: func() time.Time { return metricsNow }, logf: t.Logf}
	b.wrap(map[string]method{})
	return b
}

// set changes one setting, as a save on the platform does.
func (b *metricsBox) set(projection, field string, value any) {
	b.t.Helper()
	b.backend.mu.Lock()
	b.backend.values[projection] = maps.Clone(b.backend.values[projection])
	if b.backend.values[projection] == nil {
		b.backend.values[projection] = map[string]any{}
	}
	b.backend.values[projection][field] = value
	b.backend.mu.Unlock()
	if _, err := b.settings.Reload(context.Background()); err != nil {
		b.t.Fatal(err)
	}
}

// scrape is the answer's lines but for HELP and TYPE.
func (b *metricsBox) scrape() []string {
	b.t.Helper()
	methods := map[string]method{}
	sources := b.sources // a test may have replaced some
	b.wrap(methods)
	b.sources = sources
	res, err := methods["GetMetrics"].call(context.Background(), []byte(`{}`))
	if err != nil {
		b.t.Fatal(err)
	}
	return slices.DeleteFunc(strings.Split(strings.TrimSpace(res.(textResult).text), "\n"), func(l string) bool { return strings.HasPrefix(l, "#") })
}

// family is the lines of the families named.
func family(lines []string, names ...string) []string {
	var out []string
	for _, l := range lines {
		if slices.Contains(names, l[:strings.IndexAny(l, "{ ")]) {
			out = append(out, l)
		}
	}
	return out
}

func sameLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got\n\t%s\nwant\n\t%s", strings.Join(got, "\n\t"), strings.Join(want, "\n\t"))
	}
}

func down(lines []string) []string {
	var out []string
	for _, l := range family(lines, "pfblockerng_metrics_source_up") {
		if name, ok := strings.CutSuffix(strings.TrimPrefix(l, `pfblockerng_metrics_source_up{source="`), `"} 0`); ok {
			out = append(out, name)
		}
	}
	return out
}

// Scenario (#4974): with every source answering, each family holds what its source has, as the pfSense export has it.
func TestGetMetricsAnswersEverySource(t *testing.T) {
	b := newMetricsBox(t)
	lines := b.scrape()
	sameLines(t, down(lines))
	if up := family(lines, "pfblockerng_metrics_source_up"); len(up) != 10 {
		t.Errorf("%d sources, want 10: %v", len(up), up)
	}
	for name, want := range map[string][]string{
		"pfblockerng_info":                  {`{version="v9.8.7.a1"} 1`}, // the package's, as version_test.go sets it
		"pfblockerng_ip_table_entries":      {`{table="pfB_Abuse_v4"} 2`, `{table="pfB_Empty_v6"} 0`},
		"pfblockerng_ip_rule_packets_total": {`{table="pfB_Abuse_v4"} 18446744073709551615`, `{table="pfB_DNSBLIP_v6"} 0`},
		"pfblockerng_dnsbl_blocked_queries_total": {`{group="Upstream"} 4`, `{group="DNSBL_Ads"} 2`, `{group="DNSBL_Ads",origin="custom"} 2`,
			`{group="DNSBL_Ads",origin="custom",qtype="A",transport="UDP",listener_ip="192.0.2.1",listener_interface="lan"} 3`, `{group="DNSBL_Off"} 0`},
		"pfblockerng_dnsbl_group_entries":          {`{group="Upstream"} 0`, `{group="DNSBL_Ads"} 120`},
		"pfblockerng_dnsbl_resolver_queries_total": {` 33`, `{qtype="AAAA",transport="DoT",listener_ip="192.0.2.1",listener_interface="lan"} 9`},
		"pfblockerng_feed_last_success_timestamp_seconds": {`{feed="dnsbl:` + feedID("Ads") + `"} 1700000005`,
			`{feed="ipv4:` + feedID("On") + `"} 1700000001`},
		"pfblockerng_feed_failing":                        {`{facility="ip",feed="ip-set/Abuse/ipv4",stage="download"} 1`},
		"pfblockerng_update_last_start_timestamp_seconds": {` 1700000200`},
		"pfblockerng_update_last_end_timestamp_seconds":   {` 1700000100`},
		"fw_bouncer_dropped_packets":                      {`{ip_type="ipv4"} 3`, `{ip_type="ipv6"} 0`},
		"pfblockerng_crowdsec_lapi_requests_total":        {` 12`},
		"pfblockerng_spoa_lookups_total":                  {` 0`},
	} {
		for i := range want {
			want[i] = name + want[i]
		}
		sameLines(t, family(lines, name), want...)
	}
	if again := b.scrape(); !slices.Equal(again, lines) {
		t.Errorf("a second scrape of the same data differs:\n%s", strings.Join(again, "\n"))
	}
}

// Scenario (#4974): each source that fails or holds what is not valid is down alone: its own families are gone and every other line
// stays as it was.
func TestASourceThatFailsDropsOnlyItsOwnFamilies(t *testing.T) {
	garbage := func(b *metricsBox, path string) {
		b.t.Helper()
		for _, suffix := range []string{"-wal", "-shm"} {
			_ = os.Remove(path + suffix)
		}
		if err := os.WriteFile(path, []byte(strings.Repeat("no database ", 20)), 0o600); err != nil {
			b.t.Fatal(err)
		}
	}
	tables := []string{"pfblockerng_ip_table_entries"}
	packets := []string{"pfblockerng_ip_rule_packets_total"}
	dnsbl := []string{"pfblockerng_dnsbl_blocked_queries_total", "pfblockerng_dnsbl_group_entries"}
	resolver := []string{"pfblockerng_dnsbl_resolver_queries_total"}
	for _, tc := range []struct {
		name  string
		spoil func(b *metricsBox)
		down  []string
		gone  []string
	}{
		{"a corrupt resource index", func(b *metricsBox) { garbage(b, filepath.Join(b.stateDir, "store", "index.json")) }, []string{"pfctl"}, tables},
		{"no resource store", func(b *metricsBox) { b.resources = nil }, []string{"pfctl"}, tables},
		{"pfSense's Outpost, which refuses set-counters", func(b *metricsBox) { b.counters.Store(&link.TablesAnswer{Err: "refused: not a tables request"}) }, []string{"pf_rules"}, packets},
		{"no Outpost", func(*metricsBox) { process.SetLink(nil) }, []string{"pf_rules"}, packets},
		{"a corrupt DNSBL database", func(b *metricsBox) { garbage(b, b.stats.dnsbl) }, []string{"dnsbl_db"}, dnsbl},
		{"a DNSBL row that is not valid", func(b *metricsBox) {
			statsDB(b.t, b.stats.dnsbl, "UPDATE dnsbl SET counter = -1 WHERE groupname = 'Upstream'")
		}, []string{"dnsbl_db"}, dnsbl},
		{"a corrupt Resolver database", func(b *metricsBox) { garbage(b, b.stats.resolver) }, []string{"resolver_db"}, resolver},
		{"details above the Resolver's count", func(b *metricsBox) { statsDB(b.t, b.stats.resolver, "UPDATE dns_metric_queries SET count = 43") }, []string{"resolver_db"}, resolver},
		{"no database folder", func(b *metricsBox) { b.stats = nil }, []string{"dnsbl_db", "resolver_db"}, slices.Concat(dnsbl, resolver)},
		{"no scheduler", func(b *metricsBox) { b.sched = nil }, []string{"schedule_state"}, []string{"pfblockerng_feed_last_success_timestamp_seconds"}},
		{"no pfB-DNS host", func(b *metricsBox) { b.dns = nil }, []string{"py_sync_status"}, nil},
		{"a corrupt Updater state", func(b *metricsBox) { garbage(b, filepath.Join(b.stateDir, "updater.json")) }, []string{"sync_status", "pass_status"},
			[]string{"pfblockerng_feed_failing", "pfblockerng_update_last_start_timestamp_seconds", "pfblockerng_update_last_end_timestamp_seconds"}},
		{"a bouncer that does not run", func(b *metricsBox) { b.coreMetrics.bouncer.running = nil }, []string{"crowdsec"}, []string{"fw_bouncer", "pfblockerng_crowdsec"}},
		{"a stale bouncer status", func(b *metricsBox) { b.bouncer.UpdatedAt-- }, []string{"crowdsec"}, []string{"fw_bouncer", "pfblockerng_crowdsec"}},
		{"a bouncer status from the future", func(b *metricsBox) { b.bouncer.UpdatedAt = metricsNow.Unix() + 11 }, []string{"crowdsec"}, []string{"fw_bouncer", "pfblockerng_crowdsec"}},
		{"an SPOA listener that does not listen", func(b *metricsBox) { b.spoa.listen = "" }, []string{"spoa"}, []string{"pfblockerng_spoa"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newMetricsBox(t)
			before := b.scrape()
			tc.spoil(b)
			want := slices.DeleteFunc(slices.Clone(before), func(l string) bool {
				return slices.ContainsFunc(tc.gone, func(prefix string) bool { return strings.HasPrefix(l, prefix) })
			})
			if len(tc.gone) > 0 && len(want) == len(before) {
				t.Fatalf("the families %v were not there before", tc.gone)
			}
			for i, l := range want {
				for _, source := range tc.down {
					if l == `pfblockerng_metrics_source_up{source="`+source+`"} 1` {
						want[i] = strings.TrimSuffix(l, "1") + "0"
					}
				}
			}
			sameLines(t, b.scrape(), want...)
		})
	}
}

// Scenario (#4974): a source there is nothing to ask of has no source_up line; DNSBL that is off leaves both its sources up with no
// series and reads neither database; a package that is off has no tables.
func TestSourcesThatAreOff(t *testing.T) {
	b := newMetricsBox(t)
	b.set("crowdsec", "enabled", false)
	b.set("spoa", "enabled", false)
	lines := b.scrape()
	if up := family(lines, "pfblockerng_metrics_source_up"); len(up) != 8 || len(down(lines)) != 0 || strings.Contains(strings.Join(up, ""), "crowdsec") ||
		strings.Contains(strings.Join(up, ""), "spoa") {
		t.Errorf("sources with CrowdSec and the SPOA off: %v, want the other 8 up", up)
	}

	statsDB(t, b.stats.dnsbl, "UPDATE dnsbl SET counter = -1") // it would be down if it were read
	for _, off := range [][2]string{{"dns", "pfbDnsEnabled"}, {"policy/dnsbl", "enabled"}} {
		b.set(off[0], off[1], false)
		lines = b.scrape()
		sameLines(t, down(lines))
		sameLines(t, family(lines, "pfblockerng_dnsbl_blocked_queries_total", "pfblockerng_dnsbl_group_entries", "pfblockerng_dnsbl_resolver_queries_total"))
		b.set(off[0], off[1], true)
	}
	if got := down(b.scrape()); !slices.Equal(got, []string{"dnsbl_db"}) {
		t.Errorf("with DNSBL on again %v is down, want dnsbl_db: the database was not read before", got)
	}

	b.set("ingest", "packageDisabled", true)
	lines = b.scrape()
	sameLines(t, down(lines))
	sameLines(t, family(lines, "pfblockerng_ip_table_entries", "pfblockerng_dnsbl_blocked_queries_total"))
}

// Scenario (#4974): nothing is configured and nothing was ever written: the answer has no data and no error, and the read makes
// no file.
func TestGetMetricsOfACoreWithNothingConfiguredWritesNothing(t *testing.T) {
	b := newMetricsBox(t)
	b.backend.values = map[string]map[string]any{}
	if _, err := b.settings.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	b.stateDir, b.resources, b.stats = dir, resources.Open(filepath.Join(dir, "store")), newDNSStats(dir, nil)
	b.sched = scheduler.New(scheduler.Config{Model: scheduleModel(b.settings), StatePath: filepath.Join(dir, "schedule_state.json"), Loc: time.UTC})
	b.counters.Store(&link.TablesAnswer{})
	for _, dnsbl := range []bool{false, true} { // on: the databases pfB-DNS has not made yet
		b.set("dns", "pfbDnsEnabled", dnsbl)
		b.set("policy/dnsbl", "enabled", dnsbl)
		lines := b.scrape()
		sameLines(t, down(lines))
		sameLines(t, lines[1:3], "pfblockerng_update_last_start_timestamp_seconds 0", "pfblockerng_update_last_end_timestamp_seconds 0")
		if len(lines) != 3+8 {
			t.Errorf("lines of a Core with nothing configured:\n%s", strings.Join(lines, "\n"))
		}
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Errorf("the reads made %v", files)
	}
}

const metricsClient = `client_ip="198.51.100.7"`

// Scenario (#4974): client addresses are exported only while the setting is on and the database grants them.
func TestClientAddressesFollowTheSettingAndEachDatabase(t *testing.T) {
	b := newMetricsBox(t)
	clients := func() (blocked, resolved int) {
		lines := b.scrape()
		return strings.Count(strings.Join(family(lines, "pfblockerng_dnsbl_blocked_queries_total"), "\n"), metricsClient),
			strings.Count(strings.Join(family(lines, "pfblockerng_dnsbl_resolver_queries_total"), "\n"), metricsClient)
	}
	want := func(when string, blocked, resolved int) {
		t.Helper()
		if gotBlocked, gotResolved := clients(); gotBlocked != blocked || gotResolved != resolved {
			t.Errorf("%s: %d blocked and %d resolved lines name a client, want %d and %d", when, gotBlocked, gotResolved, blocked, resolved)
		}
	}
	want("both off", 0, 0)
	b.set("dns", "metricsClientIp", true)
	want("the setting on, no database grants", 0, 0)
	statsDB(t, b.stats.dnsbl, "UPDATE dns_metric_settings SET client_ip = 1")
	want("the DNSBL database grants", 1, 0)
	statsDB(t, b.stats.resolver, "UPDATE dns_metric_settings SET client_ip = 1")
	want("both grant", 1, 1)
	b.set("dns", "metricsClientIp", false)
	want("the setting off", 0, 0)
}

// Scenario (#4974): the owner turns client addresses off between the read and the answer, also off and on again, or the check fails.
// The answer then names no client; the counts of the lines that named one stay.
func TestAnAnswerNamesNoClientOnceTheGrantChanged(t *testing.T) {
	for name, change := range map[string]func(b *metricsBox){
		"the setting went off": func(b *metricsBox) { b.set("dns", "metricsClientIp", false) },
		"one database has a new epoch": func(b *metricsBox) {
			statsDB(b.t, b.stats.resolver, "UPDATE dns_metric_settings SET epoch = 'ffffffffffffffffffffffffffffffff'")
		},
		"a database cannot be read": func(b *metricsBox) { statsDB(b.t, b.stats.dnsbl, "UPDATE dns_metric_settings SET client_ip = 7") },
	} {
		t.Run(name, func(t *testing.T) {
			b := newMetricsBox(t)
			b.set("dns", "metricsClientIp", true)
			for _, path := range []string{b.stats.dnsbl, b.stats.resolver} {
				statsDB(t, path, "UPDATE dns_metric_settings SET client_ip = 1")
			}
			// a second client with the same labels: one series without the addresses
			statsDB(t, b.stats.resolver, "INSERT INTO dns_metric_queries VALUES ('AAAA', 'DoT', '192.0.2.1', 'lan', '198.51.100.8', 2)")
			if got := strings.Join(b.scrape(), "\n"); strings.Count(got, "client_ip=") != 3 {
				t.Fatalf("before the change the answer does not name a client three times:\n%s", got)
			}
			// the last source's data is put together after every read ended and before the check
			b.sources = append(b.sources, metricsSource{"change", func(context.Context) (func(*scrape), error) {
				return func(*scrape) { change(b) }, nil
			}})
			lines := b.scrape()
			if strings.Contains(strings.Join(lines, "\n"), "client_ip") {
				t.Errorf("the answer names a client:\n%s", strings.Join(lines, "\n"))
			}
			sameLines(t, family(lines, "pfblockerng_dnsbl_resolver_queries_total"), "pfblockerng_dnsbl_resolver_queries_total 31",
				`pfblockerng_dnsbl_resolver_queries_total{qtype="AAAA",transport="DoT",listener_ip="192.0.2.1",listener_interface="lan"} 11`)
		})
	}
}

// Scenario (#4974): the caller goes away once the statistics are put together, and the owner turns client addresses off. The method
// answers an error: a half-closed connection would still carry its text, unchecked and incomplete.
func TestACallerThatGoesAwayGetsNoText(t *testing.T) {
	b := newMetricsBox(t)
	b.set("dns", "metricsClientIp", true)
	statsDB(t, b.stats.dnsbl, "UPDATE dns_metric_settings SET client_ip = 1")
	methods := map[string]method{}
	b.wrap(methods)
	ctx, leave := context.WithCancel(t.Context())
	b.sources = append(b.sources, metricsSource{"change", func(context.Context) (func(*scrape), error) {
		return func(*scrape) { b.set("dns", "metricsClientIp", false); leave() }, nil
	}}, tableSource("late", "pfB_Late_v4"))
	if res, err := methods["GetMetrics"].call(ctx, []byte(`{}`)); res != nil || err == nil {
		t.Errorf("GetMetrics = %v, %v; want no text and an error", res, err)
	}
}

// Scenario (#4974): Core stops while it reads the sources. The caller, who still waits, gets an error and not a text with every source
// down, and a stop is no reason to log one.
func TestACoreThatStopsAnswersNoMetrics(t *testing.T) {
	b := newMetricsBox(t)
	core, stop := context.WithCancel(t.Context())
	var logged []string
	b.ctx, b.logf = core, func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	methods := map[string]method{}
	b.wrap(methods)
	b.sources = []metricsSource{{"pfctl", func(ctx context.Context) (func(*scrape), error) {
		stop()
		<-ctx.Done()
		return nil, ctx.Err()
	}}}
	res, err := methods["GetMetrics"].call(t.Context(), []byte(`{}`))
	var e *apiError
	if res != nil || !errors.As(err, &e) || e.Code != codeUnavailable {
		t.Errorf("GetMetrics = %v, %v; want no text and %s", res, err, codeUnavailable)
	}
	sameLines(t, logged)
}

// Each counter of the SPOA listener's status is the metric of its name.
func TestTheSPOACountersKeepTheirNames(t *testing.T) {
	got := spoaMetrics(spoaStatusResp{Enabled: true, EntriesV4: 1, EntriesV6: 2, Lookups: 3, Blocked: 4, Errors: 5})
	if want := (metrics.SPOA{Enabled: true, EntriesV4: 1, EntriesV6: 2, Lookups: 3, Blocked: 4, Errors: 5}); *got != want {
		t.Errorf("SPOA metrics %+v, want %+v", *got, want)
	}
}

// Scenario (#4974): the Updater and pfB-DNS hold the same failure. It is one series: a scraper refuses a text that repeats one.
func TestAFailureOfBothLedgersIsOneSeries(t *testing.T) {
	source := func(name string) metricsSource {
		return metricsSource{name, func(context.Context) (func(*scrape), error) {
			return func(s *scrape) { s.fail("dnsbl", "x", "parse"); s.fail("dnsbl", name, "parse") }, nil
		}}
	}
	got := bareMetrics(t, source("sync_status"), source("py_sync_status")).collect(t.Context()).FeedFailing
	if want := []metrics.Failure{{Facility: "dnsbl", Feed: "x", Stage: "parse"}, {Facility: "dnsbl", Feed: "sync_status", Stage: "parse"},
		{Facility: "dnsbl", Feed: "py_sync_status", Stage: "parse"}}; !slices.Equal(got, want) {
		t.Errorf("open failures %v, want %v", got, want)
	}
}

// The documentation promises an answer within 10 s, Prometheus's default scrape timeout.
func TestTheBoundsStayUnderTheScrapeTimeout(t *testing.T) {
	if metricsBound+metricsEpochBound >= 10*time.Second {
		t.Errorf("the bounds are %v and %v, want less than 10 s together", metricsBound, metricsEpochBound)
	}
}

// bareMetrics is a collector of sources alone, in a synctest bubble.
func bareMetrics(t *testing.T, sources ...metricsSource) *coreMetrics {
	return &coreMetrics{ctx: t.Context(), settings: &settings.Store{}, sources: sources, logf: t.Logf}
}

func tableSource(name, table string) metricsSource {
	return metricsSource{name, func(context.Context) (func(*scrape), error) {
		return func(s *scrape) { s.Tables = map[string]int{table: 1} }, nil
	}}
}

// Scenario (#4974): a source that hangs, whether it minds its context or not, is down once its 5 seconds are up, and the others are
// answered. The scrapes that come while it still hangs start no second read of it, and one that comes after it returned reads again.
func TestASourceThatHangsIsDownAndIsNeverReadTwiceAtOnce(t *testing.T) {
	for name, minds := range map[string]bool{"minds its context": true, "does not": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release, reads := make(chan struct{}), 0
				c := bareMetrics(t, tableSource("pfctl", "pfB_A_v4"), metricsSource{"py_sync_status", func(ctx context.Context) (func(*scrape), error) {
					reads++
					if minds {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					<-release
					return func(s *scrape) { s.fail("dnsbl", "x", "parse") }, nil
				}})
				start := time.Now()
				for range 3 {
					d := c.collect(t.Context())
					if d.SourceUp["py_sync_status"] || !d.SourceUp["pfctl"] || d.Tables["pfB_A_v4"] != 1 || len(d.FeedFailing) != 0 {
						t.Errorf("with a source that hangs: %+v", d)
					}
					synctest.Wait() // a read that minds its context is over before the next scrape
				}
				took := time.Since(start) // the bubble's clock, which only the collector's own bounds move
				if minds && (took != 3*metricsBound || reads != 3) {
					t.Errorf("three scrapes took %v and %d reads, want each its own read of %v", took, reads, metricsBound)
				}
				if !minds {
					if took != metricsBound || reads != 1 {
						t.Errorf("three scrapes took %v and %d reads, want one read and one bound of %v", took, reads, metricsBound)
					}
					close(release)
					synctest.Wait()
					if d := c.collect(t.Context()); !d.SourceUp["py_sync_status"] || len(d.FeedFailing) != 1 || reads != 2 {
						t.Errorf("after the source returned: %d reads, %+v; want a new read that is up", reads, d)
					}
				}
			})
		})
	}
}

// Scenario (#4974): a scrape joins a read that hangs past its bound and waits for another source meanwhile. The late answer of the
// hung read is older than the bound, so the scrape does not get it.
func TestAnAnswerThatComesAfterTheBoundIsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release, other := make(chan struct{}), make(chan struct{})
		c := bareMetrics(t, metricsSource{"pfctl", func(context.Context) (func(*scrape), error) {
			<-other
			return func(*scrape) {}, nil
		}}, metricsSource{"py_sync_status", func(context.Context) (func(*scrape), error) {
			<-release
			return func(s *scrape) { s.fail("dnsbl", "x", "parse") }, nil
		}})
		hung := c.start(c.sources[1])
		<-hung.ctx.Done()
		answer := make(chan metrics.Data, 1)
		go func() { answer <- c.collect(t.Context()) }()
		synctest.Wait() // the scrape joined the hung read and waits for the other source
		close(release)
		synctest.Wait() // the hung read is over
		close(other)
		if d := <-answer; !d.SourceUp["pfctl"] || d.SourceUp["py_sync_status"] || len(d.FeedFailing) != 0 {
			t.Errorf("with an answer that came after its bound: %+v", d)
		}
	})
}

// Scenario (#4974): two scrapes at the same time share one read; the first caller goes away, and the second still gets the answer.
func TestACallerThatGoesAwayEndsNoReadAnotherWaitsFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release, reads := make(chan struct{}), 0
		c := bareMetrics(t, metricsSource{"pfctl", func(ctx context.Context) (func(*scrape), error) {
			reads++
			select {
			case <-release:
				return func(s *scrape) { s.Tables = map[string]int{"pfB_A_v4": 1} }, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}})
		ctx, leave := context.WithCancel(t.Context())
		left, stayed := make(chan struct{}), make(chan int, 1)
		go func() { c.collect(ctx); close(left) }()
		go func() { stayed <- c.collect(t.Context()).Tables["pfB_A_v4"] }()
		synctest.Wait()
		leave()
		<-left // returns at once: nothing else moves the bubble's clock
		close(release)
		if got := <-stayed; got != 1 || reads != 1 {
			t.Errorf("the caller that stayed got %d entries after %d reads, want 1 of one read", got, reads)
		}
		if len(c.down) > 1 || c.down["pfctl"] != "" {
			t.Errorf("a caller that left made the source down: %v", c.down)
		}
	})
}

// Scenario (#4974): a source that panics is down, and the reason a source is down is logged once while it stays the same.
func TestASourceThatIsDownIsLoggedOncePerReason(t *testing.T) {
	t.Parallel()
	var logged []string
	fails := errors.New("first reason")
	c := bareMetrics(t, metricsSource{"pfctl", func(context.Context) (func(*scrape), error) { panic("a bug") }},
		metricsSource{"spoa", func(context.Context) (func(*scrape), error) { return nil, fails }})
	c.logf = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	for _, next := range []error{fails, fails, errors.New("second reason"), nil, fails} {
		fails = next
		if d := c.collect(t.Context()); d.SourceUp["pfctl"] || d.SourceUp["spoa"] {
			t.Errorf("up with a source that panics and one that answers %v: %v", next, d.SourceUp)
		}
	}
	sameLines(t, logged, "metrics: the source pfctl is down: panicked: a bug", "metrics: the source spoa is down: first reason",
		"metrics: the source spoa is down: second reason", "metrics: the source spoa is down: first reason")
}

// Scenario (#4974): the API's side. The answer is Prometheus text without JSON around it, a parameter and a uid that is not admitted
// are refused, and a caller that goes away leaves a server that answers the next one.
func TestGetMetricsOverTheAPI(t *testing.T) {
	b := newMetricsBox(t)
	h := start(t, func(o *options) { b.wrap(o.methods) }, nil)
	got := h.post("/v1/GetMetrics", `{}`)
	if ct := got.header.Get("Content-Type"); got.status != http.StatusOK || ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("GetMetrics = %d %s", got.status, ct)
	}
	text := string(got.body)
	if !strings.HasPrefix(text, "# HELP pfblockerng_info ") || !strings.HasSuffix(text, "source=\"spoa\"} 1\n") {
		t.Errorf("the body is not the text alone:\n%s", text)
	}
	asked := b.asked.Load()
	wantError(t, h.post("/v1/GetMetrics", `{"detail": true}`), http.StatusBadRequest, codeInvalidArgument, "detail")
	if b.asked.Load() != asked {
		t.Error("a refused request read the sources")
	}

	entered, held := make(chan struct{}, 1), make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	defer release()
	tables := b.sources[0].read
	b.sources[0].read = func(ctx context.Context) (func(*scrape), error) {
		entered <- struct{}{}
		<-held
		return tables(ctx)
	}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	gone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://pfb-core/v1/GetMetrics", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := h.client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		gone <- err
	}()
	select {
	case <-entered:
	case err := <-gone:
		t.Fatalf("the request ended before it read a source: %v", err)
	}
	leave()
	if err := <-gone; !errors.Is(err, context.Canceled) {
		t.Fatalf("the caller that left got %v", err)
	}
	release()
	if got := h.post("/v1/GetMetrics", `{}`); string(got.body) != text {
		t.Errorf("after a caller went away:\n%s\nwant the same text as before", got.body)
	}
}

func TestGetMetricsRefusesAUIDThatIsNotAdmitted(t *testing.T) {
	b := newMetricsBox(t)
	h := start(t, func(o *options) {
		b.wrap(o.methods)
		o.allowUIDs = []uint32{uint32(os.Getuid()) + 1}
	}, nil)
	if got := h.post("/v1/GetMetrics", `{}`); got.status == http.StatusOK || strings.Contains(string(got.body), "pfblockerng_") || b.asked.Load() != 0 {
		t.Errorf("an unadmitted uid got %d %s after %d requests to the Outpost", got.status, got.body, b.asked.Load())
	}
}

// Scenario (#4974): the Core that runs serves GetMetrics over what it runs with: the failure pfB-DNS holds open over a snapshot it could
// not load, and the sources of the flags it was started without are down.
func TestARunningCoreServesGetMetrics(t *testing.T) {
	dir := scratchDir(t)
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(dir, "state", "dnsbl.snapshot")
	if err := os.WriteFile(snapshot, []byte("not a snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil)
	h.reconfigure()
	got := h.post("GetMetrics", `{}`)
	if got.status != http.StatusOK {
		t.Fatalf("GetMetrics = %d %s", got.status, got.body)
	}
	lines := strings.Split(strings.TrimSpace(string(got.body)), "\n")
	if failing := family(lines, "pfblockerng_feed_failing"); len(failing) != 1 || !strings.HasPrefix(failing[0], `pfblockerng_feed_failing{facility="dnsbl",feed="`) ||
		!strings.HasSuffix(failing[0], `dnsbl.snapshot",stage="parse"} 1`) {
		t.Errorf("open failures: %v, want the snapshot's", failing)
	}
	if got := down(lines); slices.Contains(got, "py_sync_status") || slices.Contains(got, "pass_status") || !slices.Contains(got, "pf_rules") {
		t.Errorf("down: %v, want pf_rules, which this Outpost refuses, and neither pfB-DNS nor the Updates", got)
	}
}
