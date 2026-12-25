package main

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// filterActions are filterlog's words for what pf did; it has none of its own for a match rule.
var filterActions = map[string]firewall.Action{"block": firewall.Block, "pass": firewall.Permit, "unkn(%u)": firewall.Match}

// ruleActions are pf's words for the same in its rules.
var ruleActions = map[string]firewall.Action{"block": firewall.Block, "pass": firewall.Permit, "match": firewall.Match}

// ruleTracker is a rule's tracker, after its labels: a user's description may hold the word too.
var ruleTracker = regexp.MustCompile(`^.* ridentifier (\d+)`)

// listOfRule is the first pfBlockerNG list a rule matches: `<name:count>`, or `<name>` while a reload has emptied the table.
var listOfRule = regexp.MustCompile(` (from|to) (?:! )?<(pfB_[^ :>]+|crowdsec_v[46])[:>]`)

// crowdSecTrackers are the bouncer's rules (PFB_CROWDSEC_TRACKERS): a rule on its tables with another tracker is the user's own.
var crowdSecTrackers = map[string]string{"177400401": tableOf["v4"], "177400402": tableOf["v4"], "177400601": tableOf["v6"], "177400602": tableOf["v6"]}

type ruleKey struct {
	tracker string
	action  firewall.Action
}

// ztaRules are the rules that log what pfB-ZTA denies, or would (pinholes.go): pfctl does not list an anchor's rules with pf's.
var ztaRules = []ruleKey{{link.ZTAMonitorRule, firewall.Match}, {link.ZTAEnforceRule, firewall.Block}}

// ruleTable knows which of pf's rules are pfBlockerNG's, by tracker and action. It reads the rules again for a tracker and action
// it does not know, once each, and after a reload: lines of an anchor's rules carry trackers that pfctl does not list.
type ruleTable struct {
	pfctl   func(ctx context.Context, args ...string) ([]byte, error)
	rules   map[ruleKey]firewall.Rule // no list: not pfBlockerNG's
	unknown map[ruleKey]bool          // pf did not have them
	stale   atomic.Bool
	failed  error // pfctl's, in this step of the reader: it is asked again in the next
}

// reloaded has the next line read pf's rules again: a tracker may be new, or its rule on another list.
func (r *ruleTable) reloaded() { r.stale.Store(true) }

func (r *ruleTable) find(ctx context.Context, k ruleKey) (firewall.Rule, bool) {
	if slices.Contains(ztaRules, k) {
		return firewall.Rule{ID: k.tracker, List: link.ZTAList, Side: firewall.Destination}, true
	}
	rule, known := r.rules[k]
	if r.failed == nil && (r.stale.Load() || !known && !r.unknown[k]) {
		reloaded := r.stale.Swap(false) // before pfctl: a reload during it needs another look
		out, err := r.pfctl(ctx, "-vvsr")
		if err != nil {
			r.failed = fmt.Errorf("cannot read pf's rules: %w", err)
			if reloaded {
				r.reloaded()
			}
			return rule, rule.List != ""
		}
		r.rules = parseRules(out)
		if r.unknown == nil {
			r.unknown = map[ruleKey]bool{}
		}
		rule, known = r.rules[k]
		r.unknown[k] = !known
	}
	return rule, rule.List != ""
}

// parseRules reads `pfctl -vvsr`: an `@<number> <rule>` line for each rule, then indented statistics.
func parseRules(out []byte) map[ruleKey]firewall.Rule {
	rules := map[ruleKey]firewall.Rule{}
	for line := range strings.Lines(string(out)) {
		if !strings.HasPrefix(line, "@") {
			continue
		}
		_, text, _ := strings.Cut(line, " ")
		word, _, _ := strings.Cut(text, " ")
		action, filters := ruleActions[word]
		tracker := ruleTracker.FindStringSubmatch(text)
		if !filters || tracker == nil {
			continue
		}
		k := ruleKey{tracker[1], action}
		rule := firewall.Rule{ID: k.tracker}
		body, _, _ := strings.Cut(text, ` label "`)
		if m := listOfRule.FindStringSubmatch(body); m != nil && (strings.HasPrefix(m[2], "pfB_") || crowdSecTrackers[k.tracker] == m[2]) {
			rule.List, rule.Side = m[2], firewall.Source
			if m[1] == "to" {
				rule.Side = firewall.Destination
			}
		}
		rules[k] = rule // pf makes several alike of one that names several interfaces
	}
	return rules
}

// event is the firewall event of a filter log line; false: the line is none of pfBlockerNG's rules', or malformed.
// The fields: https://docs.netgate.com/pfsense/en/latest/monitoring/logs/raw-filter-format.html
func (r *ruleTable) event(ctx context.Context, line string, now time.Time) (firewall.Event, bool) {
	when, d := splitFilterLine(line, now)
	if len(d) < 9 || d[3] == "" || d[3] == "0" {
		return firewall.Event{}, false
	}
	// the positions of the protocol's name and number, the addresses, the two fields after them and the TCP flags
	var name, number, src, after, flags int
	switch d[8] {
	case "4":
		name, number, src, after, flags = 16, 15, 18, 20, 23
	case "6":
		name, number, src, after, flags = 12, 13, 15, 17, 20
	default:
		return firewall.Event{}, false
	}
	action, known := filterActions[d[6]]
	if !known || len(d) < after {
		return firewall.Event{}, false
	}
	rule, ok := r.find(ctx, ruleKey{d[3], action})
	if !ok {
		return firewall.Event{}, false
	}
	d = append(d, "", "", "", "") // a line may end after the addresses
	protocol, err := strconv.ParseUint(d[number], 10, 8)
	if err != nil {
		return firewall.Event{}, false
	}
	e := firewall.Event{Time: when, Rule: rule, Action: action, Interface: d[4], Direction: firewall.Direction(d[7]),
		Protocol: firewall.Protocol{Number: uint8(protocol), Name: d[name]}}
	e.Source, _ = netip.ParseAddr(d[src]) // one that does not parse is missing: Check refuses it
	e.Destination, _ = netip.ParseAddr(d[src+1])
	from, ferr := strconv.ParseUint(d[after], 10, 16)
	to, terr := strconv.ParseUint(d[after+1], 10, 16)
	if ferr == nil && terr == nil {
		e.Ports = &firewall.Ports{Source: uint16(from), Destination: uint16(to)}
	} else if d[after] != "" || d[after+1] != "" {
		e.Detail = []string{d[after], d[after+1]}
	}
	if protocol == firewall.TCP {
		e.TCPFlags = d[flags]
	}
	return e, e.Check() == nil
}

// splitFilterLine is a line's time and filterlog's fields, for both of pfSense's log formats: BSD (`Dec 16 09:40:35 host
// filterlog[1]: fields`) and RFC 5424 (`<134>1 2026-12-16T09:40:35.1+01:00 host filterlog 1 - - fields`). No fields: the line is
// not filterlog's. A time that cannot be read is now.
func splitFilterLine(line string, now time.Time) (time.Time, []string) {
	w := strings.Fields(line)
	program, fields := 4, 5
	if strings.HasPrefix(line, "<") {
		program, fields = 3, 7
	}
	if len(w) <= fields || !strings.HasPrefix(w[program], "filterlog") {
		return now, nil
	}
	d := strings.Split(w[fields], ",")
	if fields == 7 {
		if when, err := time.Parse(time.RFC3339, w[1]); err == nil {
			return when, d
		}
		return now, d
	}
	stamp := func(year int) (time.Time, error) {
		return time.ParseInLocation("2006 Jan 2 15:04:05", strconv.Itoa(year)+" "+strings.Join(w[:3], " "), now.Location())
	}
	when, err := stamp(now.Year())
	if err == nil && when.After(now.Add(6*time.Hour)) { // the form has no year: this is last year's
		when, err = stamp(now.Year() - 1)
	}
	if err != nil {
		return now, d
	}
	return when, d
}
