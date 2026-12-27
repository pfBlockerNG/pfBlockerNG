package update

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// What a set says of an address (SetEntry.State).
const (
	SetHeld       = "held"
	SetUnlocked   = "unlocked"   // a temporary unlock took the address out of it, until Expires
	SetSuppressed = "suppressed" // a feed of it lists the address, and Suppression keeps it out
	SetUnknown    = "unknown"    // Core cannot tell; Reason says why
)

// Why Core cannot tell what a set holds.
const (
	ReasonNotApplied = "not_applied" // no Update has had the firewall load it
	ReasonUnreadable = "unreadable"
)

// SetEntry is what one set, as the firewall has it, says of an address. A set that says nothing has none.
type SetEntry struct {
	Table      string   `json:"table"`
	Class      string   `json:"class"`               // deny, permit, match, native or crowdsec
	Action     string   `json:"action,omitempty"`    // of the rules made for it: deny, permit, match, or alias_only for none
	Direction  []string `json:"direction,omitempty"` // of those rules: egress, ingress
	State      string   `json:"state"`
	Reason     string   `json:"reason,omitempty"`
	Entry      string   `json:"entry,omitempty"`
	Expires    int64    `json:"expires,omitempty"`    // of the unlock, in Unix seconds
	Generation string   `json:"generation,omitempty"` // that the firewall applied
	Pending    bool     `json:"pending,omitempty"`    // an Update has published a newer one that is not applied yet
}

// errNoSets: no Update has built the IP sets yet.
var errNoSets = errors.New("no Update has built the IP sets")

// SetsHolding are the sets that say something of each of addrs, by table: those the firewall was last given, less the unlocks of now; and
// tables is every table it was given of their families. A set that it does not have yet is unknown, or left out while the package is off
// and nothing will give it one. With an error there may be sets that says leaves out. It writes nothing.
func SetsHolding(ctx context.Context, store *resources.Store, stateDir string, off bool, addrs []netip.Addr, now time.Time) (says map[netip.Addr][]SetEntry, tables map[string]bool, err error) {
	ids, err := store.AppliedIDs("ip-")
	if err != nil {
		return nil, nil, err
	}
	ids = slices.DeleteFunc(ids, func(id string) bool { _, ok := apply.Alias(id); return !ok })
	holes, err := IPHoles(store)
	if err != nil {
		return nil, nil, err
	}
	holes = LiveIPHoles(holes, now)
	addrs = slices.Compact(slices.SortedFunc(slices.Values(addrs), netip.Addr.Compare)) // each once
	says, tables = map[netip.Addr][]SetEntry{}, map[string]bool{}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		family := id[strings.LastIndex(id, "/")+1:]
		asked := slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return a.Is4() != (family == "ipv4") })
		if len(asked) == 0 {
			continue
		}
		set, entries, err := setHolding(store, id, family, asked, holes)
		if errors.Is(err, resources.ErrNotFound) && (off || !set.Pending) { // not pending: its removal was applied since the ids were read
			continue
		}
		tables[set.Table] = !errors.Is(err, resources.ErrNotFound)
		if err != nil {
			set.State, set.Reason = SetUnknown, ReasonUnreadable
			if !tables[set.Table] {
				set.Reason = ReasonNotApplied
			}
			for _, a := range asked {
				says[a] = append(says[a], set)
			}
		}
		for a, e := range entries {
			says[a] = append(says[a], e)
		}
	}
	for _, entries := range says {
		slices.SortFunc(entries, func(a, b SetEntry) int { return cmp.Compare(a.Table, b.Table) })
	}
	if _, err := os.Stat(filepath.Join(stateDir, ipStateName)); err != nil { // the sets there are came from an Update of the DNSBL alone
		return says, tables, errNoSets
	}
	return says, tables, nil
}

// setHolding is the set id without what it says of an address, and that of each of addrs it says something of.
func setHolding(store *resources.Store, id, family string, addrs []netip.Addr, holes []IPHole) (set SetEntry, says map[netip.Addr]SetEntry, err error) {
	set.Table, _ = apply.Alias(id)
	applied, behind, f, err := store.AppliedMembers(id)
	meta := metaOf(applied.Metadata)
	set.Class, set.Action, set.Direction, set.Pending = meta.ListClass, meta.Action, meta.Direction, behind
	if err != nil {
		return set, nil, err
	}
	defer f.Close()
	set.Generation = strconv.FormatUint(applied.Generation, 10)
	rows, err := heldBy(f, family, addrs)
	if err != nil {
		return set, nil, err
	}
	// an unlock changes the firewall's table at once, and the set at the next Update alone: the set may hold what the table does not, and
	// leave out what the table has again
	for _, a := range addrs {
		if !rows[a].IsValid() && slices.Contains(meta.Unlocked, a.String()) {
			rows[a] = netip.PrefixFrom(a, a.BitLen())
		}
	}
	var unlocked []netip.Addr
	ends := map[netip.Addr]int64{}
	for _, h := range holes {
		if a, err := netip.ParseAddr(h.Address); err == nil && rows[a].IsValid() && (meta.ListClass == denyClass || h.Table == set.Table) {
			unlocked, ends[a] = append(unlocked, a), max(ends[a], h.Expires)
		}
	}
	kept, err := keptOf(meta.Kept, family, unlocked)
	if err != nil {
		return set, nil, err
	}
	says = map[netip.Addr]SetEntry{}
	for a, row := range rows {
		e := set
		e.State, e.Entry = SetHeld, apply.Spell(row)
		if ends[a] != 0 && !kept[a].IsValid() {
			e.State, e.Expires = SetUnlocked, ends[a]
		}
		says[a] = e
	}
	return set, says, nil
}

// The kinds of a list.
const (
	KindFeed     = "feed"
	KindGeoIP    = "geoip"
	KindCustom   = "custom"
	KindResolved = "resolved" // a Custom List with Enable Domain/AS: the addresses of its domains and AS numbers
	KindDNSBL    = "dnsbl"    // DNSBLIP: the addresses that the DNSBL feeds list
)

// ListKind is the kind of the list name, by the settings, and by its name for one that they have no more: the last Update may have published
// it. For the same reason a group that is off, or whose Custom List is empty by now, counts too.
func ListKind(settings map[string]map[string]any) func(name string) string {
	kinds, resolved := map[string]string{"DNSBLIP_v4": KindDNSBL, "DNSBLIP_v6": KindDNSBL}, map[string]bool{}
	for _, family := range []string{"ipv4", "ipv6"} {
		suffix := "_" + short(family)
		for _, group := range rows(settings["feeds/"+family]["groups"]) {
			for _, e := range rows(group["entries"]) {
				if str(e, "kind") == "country" {
					kinds[str(e, "name")+suffix] = KindGeoIP
				}
			}
			for _, row := range rows(group["feeds"]) {
				kind := KindFeed
				if str(row, "format") == "geoip" {
					kind = KindGeoIP
				}
				kinds[str(row, "header")+suffix] = kind
			}
			resolved[str(group, "name")+"_custom"+suffix] = flag(group, "whoisConvert")
		}
		for _, f := range rows(settings["feeds/"+family]["feeds"]) {
			kind := KindFeed
			if flag(f, "typed") {
				if kind = KindCustom; customsource.HasNames(str(f, "text"), family) {
					kind = KindResolved
				}
			}
			kinds[str(f, "name")+suffix] = kind
		}
	}
	return func(name string) string {
		switch {
		case kinds[name] != "": // a feed may have the name of a Custom List that is empty
			return kinds[name]
		case resolved[name]:
			return KindResolved
		case strings.HasSuffix(name, "_custom_v4") || strings.HasSuffix(name, "_custom_v6"):
			return KindCustom
		}
		return KindFeed
	}
}

// SuppressedList is a list that has an address which Suppression keeps out of the set of Table.
type SuppressedList struct {
	Table, Class, Action string
	Direction            []string
	List, Entry          string
}

// SuppressedLists are the lists of tables, as they were parsed into feedDir, that have each of addrs in spite of Suppression, by the
// settings. A set can hold such an address all the same: Suppression counts from the next Update on.
func SuppressedLists(ctx context.Context, settings map[string]map[string]any, feedDir string, tables map[string]bool, addrs []netip.Addr) (map[netip.Addr][]SuppressedList, error) {
	if !flag(settings["ingest"], "suppression") {
		return nil, nil
	}
	found := map[netip.Addr][]SuppressedList{}
	for family, field := range map[string]string{"ipv4": "suppressionV4", "ipv6": "suppressionV6"} {
		text := holes(settings["policy/ip"][field])
		if text == nil {
			continue
		}
		suppressed, err := heldBy(strings.NewReader(*text), family, addrs)
		if err != nil {
			return nil, err
		}
		if len(suppressed) == 0 {
			continue
		}
		for _, g := range configuredGroups(settings, family) {
			table, _ := apply.Alias("ip-set/" + g.group + "/" + family)
			if g.class != denyClass || !tables[table] {
				continue
			}
			for _, l := range g.lists {
				if l.kind() == ipset.TypedCustom { // Suppression leaves what the administrator typed
					continue
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				text, err := readList(filepath.Join(feedDir, l.stem+".parsed.ip"))
				if err != nil {
					return nil, err
				}
				rows, err := heldBy(strings.NewReader(cidrLimited(text, l.cidr)), family, slices.Collect(maps.Keys(suppressed)))
				if err != nil {
					return nil, err
				}
				action, direction := actionOf(g.action)
				for a, row := range rows {
					found[a] = append(found[a], SuppressedList{table, g.class, action, direction, feedName(l.name), apply.Spell(row)})
				}
			}
		}
	}
	return found, nil
}
