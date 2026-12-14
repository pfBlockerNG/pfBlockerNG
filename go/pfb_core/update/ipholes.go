package update

import (
	"bufio"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// IPHolesID is the store's resource of the temporary IP unlocks Core holds (issue #1508, owner 2026-12-14): one JSON row
// per IPHole. Only Core writes it, through SetTemporaryIPUnlocks and the undo at each unlock's expiry; an Update reads it.
const IPHolesID = "ip-holes"

// IPHole is one temporary IP unlock: an address left out of the set of one table until its expiry, in Unix seconds.
type IPHole struct {
	Address string `json:"address"`
	Table   string `json:"table"`
	Expires int64  `json:"expires"`
}

// IPHoles are the unlocks the store holds, in the store's order of their rows (sorted); a store that holds none has none.
// A row that cannot be read is dropped, so the next write of the resource replaces it.
func IPHoles(store *resources.Store) ([]IPHole, error) {
	var f *os.File
	for round := 0; f == nil; round++ {
		cur, err := store.Current(IPHolesID)
		if errors.Is(err, resources.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		f, _, err = store.Body(IPHolesID, cur.Generation, resources.PartMembers, 0)
		if errors.Is(err, resources.ErrNotFound) && round < 8 {
			continue // a write published the next generation in between
		}
		if err != nil {
			return nil, err
		}
	}
	defer f.Close()
	var holes []IPHole
	lines := bufio.NewScanner(f)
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
	rows := make([]string, 0, len(holes))
	for _, h := range holes {
		b, err := json.Marshal(h)
		if err != nil {
			return err
		}
		rows = append(rows, string(b))
	}
	_, err := store.Publish(IPHolesID, rows, nil)
	return err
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
	if class, agg := strings.CutSuffix(name, "_Aggregated"); agg {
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
		// read as Core publishes it (a zero-padded length is decimal); a row it refuses is left for members() to report
		m, err := apply.Member(row, family)
		if err != nil {
			out = append(out, row)
			continue
		}
		if !strings.Contains(m, "/") {
			m += bits
		}
		p := netip.MustParsePrefix(m)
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
		out = append(out, ipset.Suppress(ipset.SuppressIn{Family: fam, Members: m + "\n", Holes: &text}).Members...)
	}
	for _, h := range holes {
		if hit[h] {
			carved = append(carved, h.String())
		}
	}
	return out, carved
}

// holesOf are the addresses of holes whose table is the alias of id.
func holesOf(holes []IPHole, id string) []netip.Addr {
	alias, _ := apply.Alias(id)
	var out []netip.Addr
	for _, h := range holes {
		if a, err := netip.ParseAddr(h.Address); err == nil && h.Table == alias {
			out = append(out, a)
		}
	}
	return out
}
