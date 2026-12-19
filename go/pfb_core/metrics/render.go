// Package metrics renders pfBlockerNG's metrics as Prometheus text (exposition format 0.0.4, docs/specs/metrics-export.md). It is
// pure: GetMetrics collects the Data. pfSense's pfb_metrics_render() makes the same text from the same data, and both run
// tests/core/fixtures/metrics_render.json.
package metrics

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
)

// ContentType is the media type of Render's text.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// sources is every value of pfblockerng_metrics_source_up's label, in the order it is written.
var sources = []string{"pfctl", "pf_rules", "dnsbl_db", "resolver_db", "schedule_state", "sync_status", "py_sync_status",
	"pass_status", "crowdsec", "spoa"}

// Data is what Render writes, in the form of pfb_metrics_render()'s input. A family without data is left out.
type Data struct {
	Version         string            `json:"version"`
	Tables          map[string]int    `json:"ip_tables"`
	RulePackets     map[string]uint64 `json:"ip_rule_packets"`
	Groups          []Group           `json:"dnsbl_groups"`
	Totals          []Total           `json:"dnsbl_totals"`
	Blocked         []Detail          `json:"dnsbl_detail"`
	ResolverQueries *uint64           `json:"resolver_queries"`
	Resolved        []Detail          `json:"resolver_detail"`
	FeedSuccess     map[string]int64  `json:"feed_success"`
	FeedFailing     []Failure         `json:"feed_failing"`
	Pass            *Pass             `json:"pass"`
	CrowdSec        *crowdsec.Status  `json:"crowdsec"`
	SPOA            *SPOA             `json:"spoa"`
	SourceUp        map[string]bool   `json:"source_up"` // a source that was not asked has no entry
}

// Group is one DNSBL group; Entries is nil for a group that is off.
type Group struct {
	Group   string `json:"group"`
	Entries *int64 `json:"entries"`
	Counter uint64 `json:"counter"`
}

// Total is the part of a group's counter that one of its owners counted with details; a group's totals never exceed its counter.
type Total struct {
	Group  string `json:"group"`
	Origin string `json:"origin"`
	Count  uint64 `json:"count"`
}

// Detail is one count by its labels, empty ones left out. A group's details never exceed the totals of their origin.
type Detail struct {
	Group             string `json:"group"`  // of a blocked query only
	Origin            string `json:"origin"` // of a blocked query only
	QType             string `json:"qtype"`
	Transport         string `json:"transport"`
	ListenerIP        string `json:"listener_ip"`
	ListenerInterface string `json:"listener_interface"`
	ClientIP          string `json:"client_ip"`
	Count             uint64 `json:"count"`
}

// Failure is one open failure.
type Failure struct {
	Facility string `json:"facility"`
	Feed     string `json:"feed"`
	Stage    string `json:"stage"`
}

// Pass is the Unix times the latest Update started and the latest one to end ended, 0 for never.
type Pass struct {
	LastStart int64 `json:"last_start"`
	LastEnd   int64 `json:"last_end"`
}

// SPOA is the SPOA listener's counters; its entries are written while pfBlockerNG's lists answer (Enabled).
type SPOA struct {
	Enabled   bool   `json:"enabled"`
	EntriesV4 int    `json:"entriesV4"`
	EntriesV6 int    `json:"entriesV6"`
	Lookups   uint64 `json:"lookups"`
	Blocked   uint64 `json:"blocked"`
	Errors    uint64 `json:"errors"`
}

// sample is one line of a family: its labels, as name and value in turn, and its value, an integer.
type sample struct {
	labels []string
	value  any
}

func one(value any, labels ...string) []sample { return []sample{{labels, value}} }

type writer struct{ strings.Builder }

func (w *writer) family(name, help string, samples []sample) {
	if len(samples) == 0 {
		return
	}
	kind := "gauge"
	if strings.HasSuffix(name, "_total") {
		kind = "counter"
	}
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	for _, s := range samples {
		w.WriteString(name)
		for i := 0; i < len(s.labels); i += 2 {
			fmt.Fprintf(w, `%s%s="%s"`, map[bool]string{true: "{", false: ","}[i == 0], s.labels[i], escape.Replace(scrub(s.labels[i+1])))
		}
		if len(s.labels) > 0 {
			w.WriteByte('}')
		}
		fmt.Fprintf(w, " %d\n", s.value)
	}
}

var escape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// scrub is s with each ill-formed part of it as one "?", as PHP's mb_scrub() leaves it: invalid UTF-8 makes a scraper refuse the
// whole text. A character cut short is one part, its bytes together.
func scrub(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r != utf8.RuneError || n > 1 {
			b.WriteString(s[i : i+n])
			i += n
			continue
		}
		for i+n < len(s) && !utf8.FullRuneInString(s[i:i+n+1]) {
			n++
		}
		b.WriteByte('?')
		i += n
	}
	return b.String()
}

// labels is d's query labels after first, without the empty ones that are optional.
func (d Detail) labels(first ...string) []string {
	out := append(first, "qtype", d.QType)
	for _, l := range [][2]string{{"transport", d.Transport}, {"listener_ip", d.ListenerIP}, {"listener_interface", d.ListenerInterface},
		{"client_ip", d.ClientIP}} {
		if l[1] != "" {
			out = append(out, l[0], l[1])
		}
	}
	return out
}

// merge is details with the counts of equal labels added up, at the place of the first: one series is written once.
func merge(details []Detail) []Detail {
	at, out := map[Detail]int{}, []Detail{}
	for _, d := range details {
		key := d
		key.Count = 0
		if i, seen := at[key]; seen {
			out[i].Count += d.Count
			continue
		}
		at[key] = len(out)
		out = append(out, d)
	}
	return out
}

// blocked is the samples of each group's counter: what no owner counted, what an origin counted without details, and the details.
func (d Data) blocked() []sample {
	totals, details := map[string][]Total{}, map[string][]Detail{}
	for _, t := range d.Totals {
		totals[t.Group] = append(totals[t.Group], t)
	}
	for _, b := range merge(d.Blocked) {
		details[b.Group] = append(details[b.Group], b)
	}
	var out []sample
	for _, g := range d.Groups {
		rest, origins, owned := g.Counter, []string{}, map[string]uint64{}
		for _, t := range totals[g.Group] {
			if _, seen := owned[t.Origin]; !seen {
				origins = append(origins, t.Origin)
			}
			owned[t.Origin] += t.Count
			rest -= t.Count
		}
		for _, b := range details[g.Group] {
			owned[b.Origin] -= b.Count
		}
		out = append(out, one(rest, "group", g.Group)...)
		for _, origin := range origins {
			if owned[origin] > 0 {
				out = append(out, one(owned[origin], "group", g.Group, "origin", origin)...)
			}
		}
		for _, b := range details[g.Group] {
			out = append(out, sample{b.labels("group", g.Group, "origin", b.Origin), b.Count})
		}
	}
	return out
}

// resolved is the samples of the Resolver's queries: what no detail counts, and the details.
func (d Data) resolved() []sample {
	if d.ResolverQueries == nil {
		return nil
	}
	rest, out := *d.ResolverQueries, one(uint64(0))
	for _, r := range merge(d.Resolved) {
		rest -= r.Count
		out = append(out, sample{r.labels(), r.Count})
	}
	out[0].value = rest
	return out
}

// byKey is one sample for each entry of values, in the order of its keys.
func byKey[V any](label string, values map[string]V, value func(V) any) []sample {
	var out []sample
	for _, key := range slices.Sorted(maps.Keys(values)) {
		out = append(out, sample{[]string{label, key}, value(values[key])})
	}
	return out
}

func itself[V any](v V) any { return v }

// Render is d as Prometheus text. The same data always makes the same text.
func Render(d Data) string {
	w := &writer{}
	w.family("pfblockerng_info", "pfBlockerNG package version.", one(1, "version", d.Version))
	w.family("pfblockerng_ip_table_entries", "Addresses in each pfB alias table.", byKey("table", d.Tables, itself))
	w.family("pfblockerng_ip_rule_packets_total", "Packets matched by pfB firewall rules, per alias.", byKey("table", d.RulePackets, itself))

	var entries []sample
	for _, g := range d.Groups {
		if g.Entries != nil {
			entries = append(entries, one(*g.Entries, "group", g.Group)...)
		}
	}
	w.family("pfblockerng_dnsbl_blocked_queries_total", "DNS queries blocked, per DNSBL group.", d.blocked())
	w.family("pfblockerng_dnsbl_group_entries", "Entries in each enabled DNSBL group.", entries)
	w.family("pfblockerng_dnsbl_resolver_queries_total", "DNS queries handled by the pfB resolver.", d.resolved())

	w.family("pfblockerng_feed_last_success_timestamp_seconds", "Unix time of the last successful check, per feed.", byKey("feed", d.FeedSuccess, itself))
	var failing []sample
	for _, f := range d.FeedFailing {
		failing = append(failing, one(1, "facility", f.Facility, "feed", f.Feed, "stage", f.Stage)...)
	}
	w.family("pfblockerng_feed_failing", "1 while a feed failure is open, by facility and stage.", failing)
	if p := d.Pass; p != nil {
		w.family("pfblockerng_update_last_start_timestamp_seconds", "Unix time the latest update pass started.", one(p.LastStart))
		w.family("pfblockerng_update_last_end_timestamp_seconds", "Unix time the latest update pass ended.", one(p.LastEnd))
	}
	if d.CrowdSec != nil {
		w.crowdSec(d.CrowdSec)
	}
	if s := d.SPOA; s != nil {
		w.family("pfblockerng_spoa_lookups_total", "HAProxy SPOA lookups handled by pfb-core's listener.", one(s.Lookups))
		w.family("pfblockerng_spoa_blocked_total", "HAProxy SPOA requests pfb-core's listener blocked (IP lists or CrowdSec).", one(s.Blocked))
		w.family("pfblockerng_spoa_errors_total", "HAProxy SPOA protocol or handler errors in pfb-core's listener.", one(s.Errors))
		if s.Enabled {
			w.family("pfblockerng_spoa_entries", "IP prefixes loaded in the pfb-core SPOA radix tree, per address family.",
				byKey("ip_type", map[string]int{"ipv4": s.EntriesV4, "ipv6": s.EntriesV6}, itself))
		}
	}

	var up []sample
	for _, source := range sources {
		if ok, asked := d.SourceUp[source]; asked {
			up = append(up, one(map[bool]int{true: 1}[ok], "source", source)...)
		}
	}
	w.family("pfblockerng_metrics_source_up", "1 when the metrics source was collected, 0 when it failed.", up)
	return w.String()
}

// crowdSec writes the bouncer's families; the fw_bouncer_* ones keep the official bouncer's names, for its dashboards.
func (w *writer) crowdSec(s *crowdsec.Status) {
	var banned []sample
	for _, family := range slices.Sorted(maps.Keys(s.Banned)) {
		for _, b := range byKey("origin", s.Banned[family].Origins, itself) {
			banned = append(banned, sample{append(b.labels, "ip_type", family), b.value})
		}
	}
	w.family("fw_bouncer_dropped_packets", "Packets dropped by the CrowdSec bouncer's rules, per address family.",
		byKey("ip_type", s.Dropped, func(c crowdsec.RuleCounters) any { return c.Packets }))
	w.family("fw_bouncer_dropped_bytes", "Bytes dropped by the CrowdSec bouncer's rules, per address family.",
		byKey("ip_type", s.Dropped, func(c crowdsec.RuleCounters) any { return c.Bytes }))
	w.family("fw_bouncer_banned_ips", "Values the CrowdSec bouncer bans, per origin and address family.", banned)
	w.family("pfblockerng_crowdsec_lapi_requests_total", "LAPI requests the CrowdSec bouncer completed since it started.", one(s.LAPIRequests))
	w.family("pfblockerng_crowdsec_lapi_errors_total", "Completed LAPI requests of the CrowdSec bouncer that failed, since it started.", one(s.LAPIErrors))
	w.family("pfblockerng_crowdsec_last_pull_timestamp_seconds", "Unix time of the CrowdSec bouncer's last successful pull.", one(s.LastPull))
	w.family("pfblockerng_crowdsec_last_error_timestamp_seconds", "Unix time of the CrowdSec bouncer's last error, 0 for none.", one(s.LastErrorTime))
	if p := s.SPOA; p != nil {
		w.family("pfblockerng_crowdsec_spoa_lookups_total", "HAProxy SPOA lookups answered by CrowdSec's check.", one(p.Lookups))
		w.family("pfblockerng_crowdsec_spoa_blocked_total", "HAProxy SPOA requests CrowdSec's check blocked.", one(p.Blocked))
		w.family("pfblockerng_crowdsec_spoa_appsec_lookups_total", "HAProxy SPOA requests forwarded to CrowdSec AppSec.", one(p.AppSecLookups))
		w.family("pfblockerng_crowdsec_spoa_appsec_blocked_total", "HAProxy SPOA requests blocked by CrowdSec AppSec.", one(p.AppSecBlocked))
		w.family("pfblockerng_crowdsec_spoa_appsec_errors_total", "CrowdSec AppSec evaluation errors or timeouts.", one(p.AppSecErrors))
		w.family("pfblockerng_crowdsec_spoa_captcha_served_total", "HAProxy SPOA requests answered with the captcha page (#4767).", one(p.CaptchaServed))
		w.family("pfblockerng_crowdsec_spoa_captcha_solved_total", "Captchas solved through HAProxy SPOA (#4767).", one(p.CaptchaSolved))
	}
}
