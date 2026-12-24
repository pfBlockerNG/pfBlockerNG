package update

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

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

// SetsHolding are the sets that say something of each of addrs, by table: those the firewall was last given, less the unlocks of now. An
// error means that nothing is known of any set. It writes nothing.
func SetsHolding(ctx context.Context, store *resources.Store, addrs []netip.Addr, now time.Time) (map[netip.Addr][]SetEntry, error) {
	all, err := store.Entries("")
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, errors.New("no Update has published a set")
	}
	holes, err := IPHoles(store)
	if err != nil {
		return nil, err
	}
	holes = LiveIPHoles(holes, now)
	says := map[netip.Addr][]SetEntry{}
	for id := range all {
		table, ok := apply.Alias(id)
		if !ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		family := id[strings.LastIndex(id, "/")+1:]
		asked := slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return a.Is4() != (family == "ipv4") })
		if len(asked) == 0 {
			continue
		}
		set := SetEntry{Table: table}
		entries, err := set.holding(store, id, family, asked, holes)
		if err != nil {
			set.State, set.Reason = SetUnknown, ReasonUnreadable
			if errors.Is(err, resources.ErrNotFound) {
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
	return says, nil
}

// holding fills s, but for what it says of one address, from the set id, and is that for each of addrs the set says something of.
func (s *SetEntry) holding(store *resources.Store, id, family string, addrs []netip.Addr, holes []IPHole) (map[netip.Addr]SetEntry, error) {
	set, behind, f, err := store.AppliedMembers(id)
	meta := metaOf(set.Metadata)
	s.Class, s.Action, s.Direction = meta.ListClass, meta.Action, meta.Direction
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s.Generation, s.Pending = strconv.FormatUint(set.Generation, 10), behind
	rows, err := heldBy(f, family, addrs)
	if err != nil {
		return nil, err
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
		if a, err := netip.ParseAddr(h.Address); err == nil && rows[a].IsValid() && (meta.ListClass == denyClass || h.Table == s.Table) {
			unlocked, ends[a] = append(unlocked, a), max(ends[a], h.Expires)
		}
	}
	kept, err := keptOf(meta.Kept, family, unlocked)
	if err != nil {
		return nil, err
	}
	says := map[netip.Addr]SetEntry{}
	for a, row := range rows {
		e := *s
		e.State, e.Entry = SetHeld, apply.Spell(row)
		if ends[a] != 0 && !kept[a].IsValid() {
			e.State, e.Expires = SetUnlocked, ends[a]
		}
		says[a] = e
	}
	return says, nil
}

// The kinds of a list.
const (
	KindFeed   = "feed"
	KindGeoIP  = "geoip"
	KindCustom = "custom"
	KindDNSBL  = "dnsbl" // DNSBLIP: the addresses that the DNSBL feeds list
)

// ListKind is the kind of the list name, by the settings.
func ListKind(settings map[string]map[string]any) func(name string) string {
	kinds := map[string]string{"DNSBLIP_v4": KindDNSBL, "DNSBLIP_v6": KindDNSBL}
	for _, family := range []string{"ipv4", "ipv6"} {
		for _, g := range configuredGroups(settings, family) {
			for _, l := range g.lists {
				switch {
				case l.custom:
					kinds[l.name] = KindCustom
				case l.country:
					kinds[l.name] = KindGeoIP
				}
			}
		}
	}
	return func(name string) string { return cmp.Or(kinds[name], KindFeed) }
}

// SuppressedList is a list that has an address which Suppression keeps out of the set of Table.
type SuppressedList struct {
	Table, Class, Action string
	Direction            []string
	List, Entry          string
}

// SuppressedLists are the lists, as they were parsed into feedDir, that have each of addrs in spite of Suppression, by the settings. A set
// can hold such an address all the same: Suppression counts from the next Update on, and De-Duplication may have left it to another set.
func SuppressedLists(ctx context.Context, settings map[string]map[string]any, feedDir string, addrs []netip.Addr) (map[netip.Addr][]SuppressedList, error) {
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
			table, ok := apply.Alias("ip-set/" + g.group + "/" + family)
			if g.class != denyClass || !ok {
				continue
			}
			for _, l := range g.lists {
				if l.kind() == ipset.TypedCustom { // Suppression leaves what the administrator typed
					continue
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				text, err := readList(filepath.Join(feedDir, l.name+".parsed.ip"))
				if err != nil {
					return nil, err
				}
				rows, err := heldBy(strings.NewReader(text), family, slices.Collect(maps.Keys(suppressed)))
				if err != nil {
					return nil, err
				}
				action, direction := actionOf(g.action)
				for a, row := range rows {
					found[a] = append(found[a], SuppressedList{table, g.class, action, direction, l.name, apply.Spell(row)})
				}
			}
		}
	}
	return found, nil
}
