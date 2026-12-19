package main

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/metrics"
)

// The validation of the statistics databases' rows for the metrics (#4974), as pfb_metrics_collect() validates them: one row that
// is not valid, or counts that do not add up, fail the whole source.

// statOwner is who a count belongs to; empty for the Resolver's.
type statOwner struct{ owner, origin, group string }

// statText is a column's text, "" for NULL, with each byte that is not UTF-8 as U+FFFD, as the statistics methods' JSON has it.
func statText(v any) (string, error) {
	switch s := v.(type) {
	case nil:
		return "", nil
	case string:
		return string([]rune(s)), nil
	}
	return "", fmt.Errorf("a label is a %T", v)
}

func statCount(v any) (uint64, error) {
	if n, ok := v.(int64); ok && n >= 0 {
		return uint64(n), nil
	}
	return 0, fmt.Errorf("a counter is %v", v)
}

func statOwnerOf(row map[string]any) (statOwner, error) {
	owner, err1 := statText(row["owner"])
	origin, err2 := statText(row["origin"])
	group, err3 := statText(row["groupname"])
	return statOwner{owner, origin, group}, errors.Join(err1, err2, err3)
}

// dnsblSeries is the groups, what their owners counted and the details of the DNSBL statistics.
func dnsblSeries(st dnsblStats) (groups []metrics.Group, totals []metrics.Total, details []metrics.Detail, err error) {
	at, left := map[string]int{}, map[string]uint64{} // of each group: its place, and what of its counter no total has yet
	for _, row := range st.Groups {
		name, err := statText(row["groupname"])
		if err != nil {
			return nil, nil, nil, err
		}
		g := metrics.Group{Group: name, Entries: statEntries(row["entries"])}
		if g.Counter, err = statCount(row["counter"]); err != nil {
			return nil, nil, nil, err
		}
		if i, seen := at[name]; seen {
			groups[i] = g // an old database can repeat a group: its last row stands
		} else {
			at[name] = len(groups)
			groups = append(groups, g)
		}
		left[name] = g.Counter
	}
	owners := map[statOwner]bool{}
	for _, row := range st.Owners {
		o, err := statOwnerOf(row)
		if err != nil {
			return nil, nil, nil, err
		}
		epoch, _ := row["epoch"].(string)
		if o.owner == "" || (o.origin != "custom" && o.origin != "builtin") || !statsEpochPattern.MatchString(epoch) || owners[o] {
			return nil, nil, nil, errors.New("an owner of DNSBL counts is not valid")
		}
		owners[o] = true
	}
	owned := map[statOwner]uint64{}
	for _, row := range st.Totals {
		o, err := statOwnerOf(row)
		if err != nil {
			return nil, nil, nil, err
		}
		n, err := statCount(row["count"])
		if err != nil {
			return nil, nil, nil, err
		}
		_, known := left[o.group]
		if _, repeated := owned[o]; repeated || !known || !owners[statOwner{o.owner, o.origin, ""}] || n > left[o.group] {
			return nil, nil, nil, errors.New("the DNSBL totals do not match their groups and owners")
		}
		owned[o] = n
		left[o.group] -= n
		totals = append(totals, metrics.Total{Group: o.group, Origin: o.origin, Count: n})
	}
	details, err = statDetails(st.Detail, owned)
	return groups, totals, details, err
}

// statEntries is a group's entries: nil for a group that is off, 0 for what is no number.
func statEntries(v any) *int64 {
	switch n := v.(type) {
	case string:
		if n == "disabled" {
			return nil
		}
	case int64:
		return &n
	case float64:
		return new(int64(n))
	}
	return new(int64)
}

// resolverSeries is the queries the Resolver answered, nil before it counted any, and their details.
func resolverSeries(st resolverStats) (*uint64, []metrics.Detail, error) {
	if len(st.Resolver) == 0 && len(st.Detail) == 0 {
		return nil, nil, nil
	}
	if len(st.Resolver) != 1 {
		return nil, nil, fmt.Errorf("the Resolver's count has %d rows", len(st.Resolver))
	}
	total, err1 := statCount(st.Resolver[0]["totalqueries"])
	queries, err2 := statCount(st.Resolver[0]["queries"])
	if err := errors.Join(err1, err2); err != nil {
		return nil, nil, err
	}
	total += queries // two signed 64-bit counts never pass 64 bits
	details, err := statDetails(st.Detail, map[statOwner]uint64{{}: total})
	return &total, details, err
}

// statDetails is the details of rows, which never count more than their owner did (left, which it spends).
func statDetails(rows []map[string]any, left map[statOwner]uint64) ([]metrics.Detail, error) {
	type series struct {
		statOwner
		metrics.Detail
	}
	seen, details := map[series]bool{}, make([]metrics.Detail, 0, len(rows))
	for _, row := range rows {
		o, err := statOwnerOf(row)
		if err != nil {
			return nil, err
		}
		d, err := statDetail(row)
		if err != nil {
			return nil, err
		}
		d.Group, d.Origin = o.group, o.origin
		n, err := statCount(row["count"])
		if err != nil {
			return nil, err
		}
		if total, owned := left[o]; !owned || n > total || seen[series{o, d}] {
			return nil, errors.New("the DNS details do not match their totals")
		}
		seen[series{o, d}] = true
		left[o] -= n
		d.Count = n
		details = append(details, d)
	}
	return details, nil
}

var (
	statQType      = regexp.MustCompile(`^[A-Z][A-Z0-9-]{0,15}$`)
	statTransports = []string{"", "UDP", "TCP", "DoT", "DoH", "DoQ"}
)

// statDetail is the query labels of row.
func statDetail(row map[string]any) (d metrics.Detail, err error) {
	var bad []error
	text := func(column string) string {
		s, err := statText(row[column])
		bad = append(bad, err)
		return s
	}
	transport, known := row["transport"].(string)
	d = metrics.Detail{QType: text("qtype"), Transport: transport, ListenerIP: text("listener_ip"), ListenerInterface: text("listener_interface"),
		ClientIP: text("client_ip")}
	if err := errors.Join(bad...); err != nil {
		return d, err
	}
	if number, ok := strings.CutPrefix(d.QType, "TYPE"); ok {
		if _, err := strconv.ParseUint(number, 10, 16); err != nil {
			return d, errors.New("a query type is not valid")
		}
	}
	if !known || !statQType.MatchString(d.QType) || !slices.Contains(statTransports, transport) {
		return d, errors.New("a query type or transport is not valid")
	}
	for _, ip := range []*string{&d.ListenerIP, &d.ClientIP} {
		if *ip == "" {
			continue
		}
		addr, err := netip.ParseAddr(*ip)
		if err != nil || addr.Zone() != "" || addr.Unmap().IsUnspecified() {
			return d, errors.New("an address is not valid")
		}
		*ip = addr.String()
	}
	if strings.ContainsFunc(d.ListenerInterface, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }) ||
		d.ListenerInterface != "" && d.ListenerIP == "" {
		return d, errors.New("a listener's interface is not valid")
	}
	return d, nil
}

// withoutClients is details with no client address; Render adds up those that then have the same labels.
func withoutClients(details []metrics.Detail) []metrics.Detail {
	out := slices.Clone(details)
	for i := range out {
		out[i].ClientIP = ""
	}
	return out
}
