package update

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// IPHolesID is the store's resource of the temporary IP unlocks Core holds (issue #1508, owner 2026-12-14): one JSON row
// per IPHole. Only Core writes it: through SetTemporaryIPUnlocks, the undo at each unlock's expiry, and the check that ends one
// after an Update (Lapsed). An Update reads it.
const IPHolesID = "ip-holes"

// denyClass is the list class of a Deny set.
const denyClass = "deny"

// IPHole is one temporary IP unlock: an address left out of every Deny set that holds it through a feed, and of the set of Table,
// the one whose alert it was unlocked from, until its expiry, in Unix seconds, at the latest (issue #4716). Table matters for a
// Native one: what a Native table does is up to the user's rules, so only the unlock's own is changed. GeoIP and Custom Source rows
// keep blocking (setMeta.Kept).
type IPHole struct {
	Address string `json:"address"`
	Table   string `json:"table"`
	Expires int64  `json:"expires"`
}

// IPHoles are the unlocks the store holds, in the store's order of their rows (sorted); a store that holds none has none.
// A row that cannot be read is dropped, so the next write of the resource replaces it.
func IPHoles(store *resources.Store) ([]IPHole, error) {
	_, f, err := store.CurrentMembers(IPHolesID)
	if errors.Is(err, resources.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var holes []IPHole
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, resources.MaxMemberLength+1)
	for lines.Scan() {
		var h IPHole
		if json.Unmarshal(lines.Bytes(), &h) == nil {
			holes = append(holes, h)
		}
	}
	return holes, lines.Err()
}

// SetIPHoles publishes holes. The caller is the store's one writer.
func SetIPHoles(store *resources.Store, holes []IPHole) error {
	return resources.PublishJSON(store, IPHolesID, holes)
}

// setMeta is what the unlocks read of a set's metadata; one Core cannot read is empty.
type setMeta struct {
	ListClass string   `json:"listClass"`
	Action    string   `json:"action"`
	Direction []string `json:"direction"`
	Unlocked  []string `json:"unlocked"` // the addresses its build left out as unlocks
	Kept      []string `json:"kept"`     // the files of its GeoIP and Custom Sources, whose rows no unlock lifts
}

func metaOf(raw json.RawMessage) (m setMeta) {
	_ = json.Unmarshal(raw, &m)
	return m
}

// Covers reports whether table's set, as Core last built it, holds address: a row of it does, or the build left the address
// out as an unlock. A table no resource is applied to, and one Core holds no set of, holds none.
func Covers(store *resources.Store, table, address string) (bool, error) {
	id, ok := TableID(table)
	addr, err := netip.ParseAddr(address)
	if !ok || err != nil {
		return false, nil
	}
	cur, f, err := store.CurrentMembers(id)
	if errors.Is(err, resources.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	if slices.Contains(metaOf(cur.Metadata).Unlocked, addr.String()) {
		return true, nil
	}
	held, err := heldBy(f, id[strings.LastIndex(id, "/")+1:], []netip.Addr{addr})
	return len(held) > 0, err
}

// Kept reports whether GeoIP or a Custom Source of table's set holds address, so that an unlock does not lift its block there.
func Kept(store *resources.Store, table, address string) (bool, error) {
	id, ok := TableID(table)
	addr, err := netip.ParseAddr(address)
	if !ok || err != nil {
		return false, nil
	}
	cur, err := store.Current(id)
	if errors.Is(err, resources.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	held, err := keptOf(metaOf(cur.Metadata).Kept, id[strings.LastIndex(id, "/")+1:], []netip.Addr{addr})
	return len(held) > 0, err
}

// KeptLists are the names of the files, in the folder of the Deny lists, of the GeoIP and Custom Sources of every Deny set: no unlock lifts them. It
// only reads the store.
func KeptLists(store *resources.Store) (map[string]bool, error) {
	sets, err := store.Metadata("ip-set/")
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, raw := range sets {
		if meta := metaOf(raw); meta.ListClass == denyClass {
			for _, path := range meta.Kept {
				names[filepath.Base(path)] = true
			}
		}
	}
	return names, nil
}

// PermitRows are the networks of table's set as the firewall was last given it; none when it is no Permit set, or the firewall has none. It only reads
// the store.
func PermitRows(store *resources.Store, table string) ([]netip.Prefix, error) {
	id, ok := TableID(table)
	if !ok {
		return nil, nil
	}
	set, _, f, err := store.AppliedMembers(id)
	if errors.Is(err, resources.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if metaOf(set.Metadata).ListClass != "permit" {
		return nil, nil
	}
	var nets []netip.Prefix
	rows := bufio.NewScanner(f)
	rows.Buffer(nil, resources.MaxMemberLength+1)
	for rows.Scan() {
		if p, err := apply.Network(rows.Text(), id[strings.LastIndex(id, "/")+1:]); err == nil {
			nets = append(nets, p)
		}
	}
	return nets, rows.Err()
}

// heldBy are those of addrs that a row of r holds, each with the first such row, found in one pass over r.
func heldBy(r io.Reader, family string, addrs []netip.Addr) (map[netip.Addr]netip.Prefix, error) {
	addrs = slices.Compact(slices.SortedFunc(slices.Values(addrs), netip.Addr.Compare))
	held := map[netip.Addr]netip.Prefix{}
	rows := bufio.NewScanner(r)
	rows.Buffer(nil, resources.MaxMemberLength+1)
	for len(held) < len(addrs) && rows.Scan() {
		p, err := apply.Network(rows.Text(), family)
		if err != nil {
			continue
		}
		i, _ := slices.BinarySearchFunc(addrs, p.Addr(), netip.Addr.Compare)
		for ; i < len(addrs) && p.Contains(addrs[i]); i++ {
			if _, ok := held[addrs[i]]; !ok {
				held[addrs[i]] = p
			}
		}
	}
	return held, rows.Err()
}

// keptOf are those of addrs that a row of lists, the files of a set's GeoIP and Custom Sources, holds. A list that is gone has none.
func keptOf(lists []string, family string, addrs []netip.Addr) (map[netip.Addr]netip.Prefix, error) {
	kept := map[netip.Addr]netip.Prefix{}
	for _, path := range lists {
		if len(addrs) == 0 {
			break
		}
		text, err := readList(path)
		if err != nil {
			return nil, err
		}
		held, err := heldBy(strings.NewReader(text), family, addrs)
		if err != nil {
			return nil, err
		}
		maps.Copy(kept, held)
	}
	return kept, nil
}

// DenyTables are the tables whose set Core built as a Deny one (its metadata "listClass"), the Deny aggregates included, in the
// order of their resources' ids.
func DenyTables(store *resources.Store) ([]string, error) {
	var tables []string
	for _, prefix := range []string{"ip-aggregate/", "ip-set/"} {
		ids, err := store.IDs(prefix)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			cur, err := store.Current(id)
			if errors.Is(err, resources.ErrNotFound) { // an Update removed it since
				continue
			}
			if err != nil {
				return nil, err
			}
			if table, ok := apply.Alias(id); ok && metaOf(cur.Metadata).ListClass == denyClass {
				tables = append(tables, table)
			}
		}
	}
	return tables, nil
}

// HoleTables are the tables h lifts the block of: its own and each Deny table whose set covers its address (Covers) through feeds
// alone (Kept), without those an unlock of others lifts too. With end, the tables its end puts the address back into: also those
// GeoIP or a Custom Source holds it in, since a list that got the address during the unlock may not have reached pf. A table whose
// set cannot be read is left out and named by err; the rest are given.
func HoleTables(store *resources.Store, h IPHole, end bool, others ...IPHole) ([]string, error) {
	deny, err := DenyTables(store)
	if err != nil {
		return nil, err
	}
	lifted := map[string]bool{}
	for _, o := range others {
		if o.Address == h.Address {
			for _, t := range append([]string{o.Table}, deny...) {
				lifted[t] = true
			}
		}
	}
	var tables []string
	var errs []error
	family := h.Table[max(0, len(h.Table)-3):] // _v4 or _v6
	for _, t := range append([]string{h.Table}, deny...) {
		if lifted[t] || !strings.HasSuffix(t, family) {
			continue
		}
		lifted[t] = true
		ok, err := Covers(store, t, h.Address)
		if ok && !end {
			var kept bool
			kept, err = Kept(store, t, h.Address)
			ok = !kept
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("the set of %s cannot be read: %w", t, err))
		} else if ok {
			tables = append(tables, t)
		}
	}
	return tables, errors.Join(errs...)
}

// Lapsed reports whether h lifts nothing any more because GeoIP or a Custom Source blocks its address (issue #5811): a table h covers
// holds the address, and none of them holds it through feeds alone. An address no table holds is no such case: a feed can bring it back.
func Lapsed(store *resources.Store, h IPHole) (bool, error) {
	lifts, err := HoleTables(store, h, false)
	if len(lifts) > 0 {
		return false, nil // also when another set cannot be read
	}
	if err != nil {
		return false, err
	}
	holds, err := HoleTables(store, h, true)
	return err == nil && len(holds) > 0, err
}

// LiveIPHoles are the holes whose expiry is after now, in their order.
func LiveIPHoles(holes []IPHole, now time.Time) []IPHole {
	live, t := []IPHole{}, now.Unix()
	for _, h := range holes {
		if h.Expires > t {
			live = append(live, h)
		}
	}
	return live
}

// TableID is the resource a table is applied from, as Alias maps it: ok is false for a name no resource is applied to.
func TableID(table string) (id string, ok bool) {
	name, ok := strings.CutPrefix(table, "pfB_")
	if !ok || len(name) < 3 {
		return "", false
	}
	family := map[string]string{"_v4": "ipv4", "_v6": "ipv6"}[name[len(name)-3:]]
	if family == "" {
		return "", false
	}
	name = name[:len(name)-3]
	id = "ip-set/" + name + "/" + family
	if class, agg := strings.CutSuffix(name, "_Aggregated"); agg && slices.Contains([]string{"Deny", "Permit", "Match", "Native"}, class) {
		id = "ip-aggregate/" + strings.ToLower(class) + "/" + family
	}
	if alias, ok := apply.Alias(id); !ok || alias != table {
		return "", false
	}
	return id, true
}

// punch is body without the addresses of holes, and the holes it left out (those a row held): each row that holds one is
// replaced by the prefixes of the rest of it, as an Exempt group opens it (ipset.Suppress), and every other row is left as it is.
func punch(body []string, family string, holes []netip.Addr) (out []string, carved []string) {
	if len(holes) == 0 {
		return body, nil
	}
	fam, bits := ipset.V4, "/32"
	if family == "ipv6" {
		fam, bits = ipset.V6, "/128"
	}
	hit := map[netip.Addr]bool{}
	out = make([]string, 0, len(body))
	for _, row := range body {
		p, err := apply.Network(row, family) // a row it refuses is left for networks() to report
		if err != nil {
			out = append(out, row)
			continue
		}
		var text string
		for _, h := range holes {
			if p.Contains(h) {
				text += h.String() + bits + "\n"
				hit[h] = true
			}
		}
		if text == "" {
			out = append(out, row)
			continue
		}
		out = append(out, ipset.Suppress(ipset.SuppressIn{Family: fam, Members: p.String() + "\n", Holes: &text}).Members...)
	}
	for _, h := range holes {
		if hit[h] {
			carved = append(carved, h.String())
		}
	}
	return out, carved
}

// punched is body without the holes of id's set that none of kept, the files of its GeoIP and Custom Sources, holds. meta, its
// metadata, names kept and the holes left out (setMeta).
func punched(body []string, family, id string, holes []IPHole, kept []string, meta map[string]any) ([]string, error) {
	if kept != nil {
		meta["kept"] = kept
	}
	addrs := holesOf(holes, id, meta["listClass"] == denyClass)
	held, err := keptOf(kept, family, addrs)
	if err != nil {
		return nil, err
	}
	out, carved := punch(body, family, slices.DeleteFunc(addrs, func(a netip.Addr) bool { return held[a].IsValid() }))
	if carved != nil {
		meta["unlocked"] = carved
	}
	return out, nil
}

// holesOf are the addresses of holes left out of id's set: every one of its family for a Deny set, else those whose table is the
// alias of id.
func holesOf(holes []IPHole, id string, deny bool) []netip.Addr {
	alias, _ := apply.Alias(id)
	var out []netip.Addr
	for _, h := range holes {
		if a, err := netip.ParseAddr(h.Address); err == nil && a.Is4() == strings.HasSuffix(id, "ipv4") && (deny || h.Table == alias) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}
