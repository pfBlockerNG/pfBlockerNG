package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/metrics"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/scheduler"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// The bounds of GetMetrics (#4974): a source's read, and the check of the client epochs after the reads. Together they stay under
// Prometheus's default scrape timeout of 10 s.
const (
	metricsBound      = 5 * time.Second
	metricsEpochBound = 2 * time.Second
)

// scrape is what the sources of one answer gave.
type scrape struct {
	metrics.Data
	epochs map[string]string // by database: the epoch its client addresses were read under
}

// metricsSource is one value of pfblockerng_metrics_source_up. read answers what the source adds to a scrape, which may share it
// with another one and so never changes it; neither that nor an error is a source there is nothing to ask of.
type metricsSource struct {
	name string
	read func(ctx context.Context) (func(*scrape), error)
}

// metricsRead is one read of a source, which every scrape that comes while it runs waits for.
type metricsRead struct {
	ctx  context.Context // ends metricsBound after the read started
	done chan struct{}   // closed once set and err stand
	set  func(*scrape)
	err  error
}

// coreMetrics collects Core's metrics. What Core runs without is nil: its sources are down.
type coreMetrics struct {
	ctx       context.Context // Core's run
	settings  *settings.Store
	stateDir  string
	resources *resources.Store
	stats     *dnsStats
	sched     *scheduler.Scheduler
	dns       *pfbDNS
	bouncer   *crowdSecHost
	spoa      *spoaEngine
	now       func() time.Time
	logf      func(string, ...any)
	sources   []metricsSource // in the order their data is put together

	mu    sync.Mutex
	reads map[string]*metricsRead // those under way, by source: one that hangs is never started again beside itself
	down  map[string]string       // why each source is down, logged once while it stays so
}

func (c *coreMetrics) wrap(methods map[string]method) {
	c.sources = []metricsSource{{"pfctl", c.tables}, {"pf_rules", c.rulePackets}, {"dnsbl_db", c.dnsblStats}, {"resolver_db", c.resolverStats},
		{"schedule_state", c.feedSuccess}, {"sync_status", c.openFailures}, {"py_sync_status", c.dnsLedger}, {"pass_status", c.pass},
		{"crowdsec", c.crowdSec}, {"spoa", c.spoaCounters}}
	methods["GetMetrics"] = method{call: func(ctx context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		data := c.collect(ctx)
		if c.over(ctx) { // a caller that only closed its sending half would still read data that is partial and unchecked
			return nil, newError(codeUnavailable, "the request ended before its answer")
		}
		return textResult{metrics.ContentType, metrics.Render(data)}, nil
	}}
}

// over is whether the caller went away or Core stops, which ends every read.
func (c *coreMetrics) over(ctx context.Context) bool { return ctx.Err() != nil || c.ctx.Err() != nil }

// collect reads every source at the same time. One that fails, or does not answer within metricsBound, is down and adds nothing.
// Once the request is over, what it returns is not to be used.
func (c *coreMetrics) collect(ctx context.Context) metrics.Data {
	reads := make([]*metricsRead, len(c.sources))
	for i, s := range c.sources {
		reads[i] = c.start(s)
	}
	out := scrape{Data: metrics.Data{Version: coreVersion(), SourceUp: map[string]bool{}}, epochs: map[string]string{}}
	for i, s := range c.sources {
		set, err := reads[i].wait(ctx)
		if c.over(ctx) {
			return out.Data
		}
		c.note(s.name, err)
		switch {
		case err != nil:
			out.SourceUp[s.name] = false
		case set != nil:
			out.SourceUp[s.name] = true
			set(&out)
		}
	}
	if len(out.epochs) > 0 && !c.clientsStand(ctx, out.epochs) {
		out.Blocked, out.Resolved = withoutClients(out.Blocked), withoutClients(out.Resolved)
	}
	return out.Data
}

// start is the read of s under way, or a new one. It is Core's, not the caller's: a caller that goes away ends no read another
// one waits for.
func (c *coreMetrics) start(s metricsSource) *metricsRead {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.reads[s.name]; r != nil {
		return r
	}
	ctx, cancel := context.WithTimeout(c.ctx, metricsBound)
	r := &metricsRead{ctx: ctx, done: make(chan struct{})}
	if c.reads == nil {
		c.reads = map[string]*metricsRead{}
	}
	c.reads[s.name] = r
	go func() {
		defer cancel()
		defer func() {
			if p := recover(); p != nil {
				r.set, r.err = nil, fmt.Errorf("panicked: %v", p)
			}
			if ctx.Err() != nil { // a scrape that joined the read late gets no answer older than metricsBound
				r.set, r.err = nil, errNoAnswer
			}
			c.mu.Lock()
			delete(c.reads, s.name)
			c.mu.Unlock()
			close(r.done)
		}()
		r.set, r.err = s.read(ctx)
	}()
	return r
}

var errNoAnswer = errors.New("no answer in time")

// wait is what the read answers, or an error once its time is up or ctx ends.
func (r *metricsRead) wait(ctx context.Context) (func(*scrape), error) {
	select {
	case <-r.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.ctx.Done():
		select {
		case <-r.done: // an answered read's context ends too
		default:
			return nil, errNoAnswer
		}
	}
	return r.set, r.err
}

// note logs why the source is down, once while the reason stays.
func (c *coreMetrics) note(name string, err error) {
	reason := ""
	if err != nil {
		reason = output.OneLine(err.Error(), 300)
	}
	c.mu.Lock()
	was := c.down[name]
	if c.down == nil {
		c.down = map[string]string{}
	}
	c.down[name] = reason
	c.mu.Unlock()
	if reason != "" && reason != was {
		c.logf("metrics: the source %s is down: %s", name, reason)
	}
}

// on is the boolean setting field of a projection; false while the settings do not hold it.
func (c *coreMetrics) on(projection, field string) bool {
	values, err := c.settings.GetClear(projection)
	if err != nil {
		return false
	}
	on, _ := values[field].(bool)
	return on
}

// tables is the entries of each set, as the resource store describes it. A package that is off has its tables taken down.
func (c *coreMetrics) tables(context.Context) (func(*scrape), error) {
	if c.resources == nil {
		return nil, errors.New("Core has no resource store")
	}
	entries, err := c.resources.Entries("ip-set/") // the aggregates are ip-aggregate/
	if err != nil {
		return nil, err
	}
	tables, off := map[string]int{}, c.on("ingest", "packageDisabled")
	for id, n := range entries {
		if alias, ok := apply.Alias(id); ok && !off {
			tables[alias] = n
		}
	}
	return func(s *scrape) { s.Tables = tables }, nil
}

// aggregatedSet is the name of an aggregate's set, which the metrics leave out (pfb_widget_alias_hidden()).
var aggregatedSet = regexp.MustCompile(`^pfB_(Deny|Permit|Match|Native)_Aggregated_v[46]$`)

// rulePackets is the packets of each set's rules, as the Outpost counts them; pfSense's Outpost does not.
func (c *coreMetrics) rulePackets(ctx context.Context) (func(*scrape), error) {
	answer, err := process.Tables(ctx, []string{"set-counters"}, nil)
	if err != nil {
		return nil, err
	}
	return func(s *scrape) { s.RulePackets = packetsOf(answer.SetCounters) }, nil
}

func packetsOf(sets map[string]link.RuleCounters) map[string]uint64 {
	packets := map[string]uint64{}
	for name, counters := range sets {
		if strings.HasPrefix(name, "pfB_") && !aggregatedSet.MatchString(name) {
			packets[name] = counters.Packets
		}
	}
	return packets
}

// dnsblActive is pfb_dnsbl_active(): while it is not, the statistics hold nothing to export, and neither database is read.
func (c *coreMetrics) dnsblActive() bool {
	return !c.on("ingest", "packageDisabled") && c.on("dns", "pfbDnsEnabled") && c.on("policy/dnsbl", "enabled")
}

// clients is whether the addresses of a database that grants them under epoch may be exported.
func (c *coreMetrics) clients(epoch string) bool {
	return epoch != "" && c.on("dns", "metricsClientIp")
}

var errNoStats = errors.New("Core has no statistics databases")

func (c *coreMetrics) dnsblStats(ctx context.Context) (func(*scrape), error) {
	if !c.dnsblActive() {
		return func(*scrape) {}, nil
	}
	if c.stats == nil {
		return nil, errNoStats
	}
	st, err := c.stats.readDNSBL(ctx, true)
	if err != nil {
		return nil, err
	}
	groups, totals, details, err := dnsblSeries(st)
	if err != nil {
		return nil, err
	}
	clients := c.clients(st.ClientEpoch)
	if !clients {
		details = withoutClients(details)
	}
	return func(s *scrape) {
		s.Groups, s.Totals, s.Blocked = groups, totals, details
		if clients {
			s.epochs["dnsbl"] = st.ClientEpoch
		}
	}, nil
}

func (c *coreMetrics) resolverStats(ctx context.Context) (func(*scrape), error) {
	if !c.dnsblActive() {
		return func(*scrape) {}, nil
	}
	if c.stats == nil {
		return nil, errNoStats
	}
	st, err := c.stats.readResolver(ctx, true)
	if err != nil {
		return nil, err
	}
	total, details, err := resolverSeries(st)
	if err != nil {
		return nil, err
	}
	clients := c.clients(st.ClientEpoch)
	if !clients {
		details = withoutClients(details)
	}
	return func(s *scrape) {
		s.ResolverQueries, s.Resolved = total, details
		if clients {
			s.epochs["resolver"] = st.ClientEpoch
		}
	}, nil
}

// clientsStand is whether the owner still exports client addresses and every database still grants the epoch they were read under, so
// that off and on again is seen too. It looks once, after the reads, at one database after the other: a change during that look can miss
// this answer, never one whose request comes after the change.
func (c *coreMetrics) clientsStand(ctx context.Context, epochs map[string]string) bool {
	if !c.on("dns", "metricsClientIp") {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, metricsEpochBound)
	defer cancel()
	valid, err := c.stats.epochsValid(ctx, epochs)
	return err == nil && valid
}

// feedSuccess is the last success of each feed that is configured and enabled: the schedule's state keeps those of others too.
// A feed is named by its type and its name, which is unique in the type, as before it had an ID (issue #6119).
func (c *coreMetrics) feedSuccess(context.Context) (func(*scrape), error) {
	if c.sched == nil {
		return nil, errors.New("Core schedules no Updates")
	}
	view, err := c.sched.View()
	if err != nil {
		return nil, err
	}
	feeds := map[string]map[string]any{}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl"} {
		if feeds[id], err = c.settings.GetClear(id); err != nil {
			return nil, err
		}
	}
	names := map[string]string{}
	for _, l := range feedset.Read(feeds, "").Lists {
		names[l.ID()] = l.Kind + ":" + l.LogName()
	}
	success := map[string]int64{}
	for _, e := range view.Model.Entries {
		if at, ok := view.LastSuccessfulCheck[e.ID]; ok && e.Enabled && names[e.ID] != "" { // an Extra has no name
			success[names[e.ID]] = at
		}
	}
	return func(s *scrape) { s.FeedSuccess = success }, nil
}

func (c *coreMetrics) openFailures(context.Context) (func(*scrape), error) {
	rec, err := update.ReadRecord(c.stateDir)
	return func(s *scrape) {
		for _, f := range rec.Open {
			s.fail(f.Facility, f.Item, f.Stage)
		}
	}, err
}

// dnsLedger is the decider's open failures; pfB-DNS that does not serve the DNSBL has none.
func (c *coreMetrics) dnsLedger(context.Context) (func(*scrape), error) {
	if c.dns == nil {
		return nil, errors.New("Core does not host pfB-DNS")
	}
	st, err := c.dns.gateway.Status()
	if err != nil {
		return nil, err
	}
	return func(s *scrape) {
		if st.DNSBL != nil {
			for _, f := range st.DNSBL.Ledger {
				s.fail(f.Facility, f.Item, f.Stage)
			}
		}
	}, nil
}

// fail adds an open failure; one both ledgers hold is one series.
func (s *scrape) fail(facility, feed, stage string) {
	if f := (metrics.Failure{Facility: facility, Feed: feed, Stage: stage}); !slices.Contains(s.FeedFailing, f) {
		s.FeedFailing = append(s.FeedFailing, f)
	}
}

func (c *coreMetrics) pass(context.Context) (func(*scrape), error) {
	rec, err := update.ReadRecord(c.stateDir)
	return func(s *scrape) { s.Pass = &metrics.Pass{LastStart: rec.LastStart, LastEnd: rec.LastEnd} }, err
}

// crowdSec is the bouncer's status, no source while it should not run. One older than three of its intervals, or more than one
// ahead of the clock, is no longer its state (pfb_crowdsec_status_fresh()).
func (c *coreMetrics) crowdSec(context.Context) (func(*scrape), error) {
	if c.bouncer.wanted() == nil {
		return nil, nil
	}
	st := c.bouncer.status()
	if st == nil {
		return nil, errors.New("no bouncer runs")
	}
	if age := c.now().Unix() - st.UpdatedAt; age > 3*st.UpdateFrequencySeconds || age < -st.UpdateFrequencySeconds {
		return nil, errors.New("the bouncer's status is stale")
	}
	return func(s *scrape) { s.CrowdSec = st }, nil
}

// spoaCounters is the SPOA listener's, no source while pfBlockerNG's lists are not to answer it.
func (c *coreMetrics) spoaCounters(context.Context) (func(*scrape), error) {
	if !c.on("spoa", "enabled") {
		return nil, nil
	}
	st := c.spoa.status()
	if st.Listen == "" {
		return nil, errors.New("the SPOA listener does not listen")
	}
	return func(s *scrape) { s.SPOA = spoaMetrics(st) }, nil
}

func spoaMetrics(st spoaStatusResp) *metrics.SPOA {
	return &metrics.SPOA{Enabled: st.Enabled, EntriesV4: st.EntriesV4, EntriesV6: st.EntriesV6, Lookups: st.Lookups,
		Blocked: st.Blocked, Errors: st.Errors}
}
