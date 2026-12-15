package update

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// IPHolesID is the store's resource of the temporary IP unlocks Core holds (issue #1508, owner 2026-12-14): one JSON row
// per IPHole. Only Core writes it, through SetTemporaryIPUnlocks and the undo at each unlock's expiry; an Update reads it.
const IPHolesID = "ip-holes"

// denyClass is the list class of a Deny set.
const denyClass = "deny"

// IPHole is one temporary IP unlock: an address left out of every Deny set, and of the set of Table, the one whose alert it was
// unlocked from, until its expiry, in Unix seconds (issue #4716). Table matters for a Native one: what a Native table does is up
// to the user's rules, so only the unlock's own is changed.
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

// Covers reports whether table's set, as Core last built it, holds address: a row of it does, or the build left the address
// out as an unlock (its metadata "unlocked"). A table no resource is applied to, and one Core holds no set of, holds none.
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
	var meta struct {
		Unlocked []string `json:"unlocked"`
	}
	_ = json.Unmarshal(cur.Metadata, &meta) // metadata Core cannot read names nothing
	if slices.Contains(meta.Unlocked, addr.String()) {
		return true, nil
	}
	family := id[strings.LastIndex(id, "/")+1:]
	rows := bufio.NewScanner(f)
	rows.Buffer(nil, resources.MaxMemberLength+1)
	for rows.Scan() {
		if p, err := memberPrefix(rows.Text(), family); err == nil && p.Contains(addr) {
			return true, nil
		}
	}
	return false, rows.Err()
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
			if err != nil {
				return nil, err
			}
			var meta struct {
				ListClass string `json:"listClass"`
			}
			_ = json.Unmarshal(cur.Metadata, &meta) // metadata Core cannot read names no class
			if table, ok := apply.Alias(id); ok && meta.ListClass == denyClass {
				tables = append(tables, table)
			}
		}
	}
	return tables, nil
}

// HoleTables are the tables h lifts the block of: its own and each Deny table whose set covers its address (Covers), without
// those an unlock of others lifts too. A table whose set cannot be read is left out and named by err; the rest are given.
func HoleTables(store *resources.Store, h IPHole, others ...IPHole) ([]string, error) {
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
	for _, t := range append([]string{h.Table}, deny...) {
		if lifted[t] || !strings.HasSuffix(t, h.Table[max(0, len(h.Table)-3):]) { // _v4 or _v6, as its own table
			continue
		}
		lifted[t] = true
		ok, err := Covers(store, t, h.Address)
		if err != nil {
			errs = append(errs, fmt.Errorf("the set of %s cannot be read: %w", t, err))
		} else if ok {
			tables = append(tables, t)
		}
	}
	return tables, errors.Join(errs...)
}

// memberPrefix is row as the prefix Core publishes it: a zero-padded length is decimal, and an address is its host prefix.
func memberPrefix(row, family string) (netip.Prefix, error) {
	m, err := apply.Member(row, family)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !strings.Contains(m, "/") {
		a, err := netip.ParseAddr(m)
		return netip.PrefixFrom(a, a.BitLen()), err
	}
	return netip.ParsePrefix(m)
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
// replaced by the prefixes of the rest of it, as suppression carves it (ipset.Suppress), and every other row is left as it is.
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
		p, err := memberPrefix(row, family) // a row it refuses is left for members() to report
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

// punched is body without the holes of id's set, whose metadata is meta, and meta names the holes it left out ("unlocked").
func punched(body []string, family, id string, holes []IPHole, meta map[string]any) []string {
	out, carved := punch(body, family, holesOf(holes, id, meta["listClass"] == denyClass))
	if carved != nil {
		meta["unlocked"] = carved
	}
	return out
}

// holesOf are the addresses of holes left out of id's set: every one for a Deny set, else those whose table is the alias of id.
func holesOf(holes []IPHole, id string, deny bool) []netip.Addr {
	alias, _ := apply.Alias(id)
	var out []netip.Addr
	for _, h := range holes {
		if a, err := netip.ParseAddr(h.Address); err == nil && (deny || h.Table == alias) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}
