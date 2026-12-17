package eventlog

import (
	"bufio"
	"cmp"
	"errors"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// index is the published lists of one generation: which feed and which entry of it hold an address. An Update makes a new one.
type index struct {
	classes map[firewall.Action]*table // the lists a rule of each action was made from, but for the native ones
	native  *table                     // those of every action
	et      *table                     // the ET IQRisk categories
	country func() *table              // the countries' lists, read at their first use: only a continent's rule needs them
}

// table is the entries of some lists, in the lists' order. An IPv4 entry takes 8 bytes and an IPv6 one 20; a prefix trie (bart) took
// eight times the memory.
type table struct {
	names []string     // the lists' names, by the number an entry keeps
	v4    [34][]uint64 // by prefix length, a bare address after /32: the network and, in the low half, the list's number; sorted
	v6    [130][]entry6
}

type entry6 struct {
	addr [16]byte
	list uint32
}

func compare6(a, b entry6) int {
	return cmp.Or(slices.Compare(a.addr[:], b.addr[:]), cmp.Compare(a.list, b.list))
}

// loadIndex reads the lists the last Update published in dbDir, and those of the countries in ccDir when they are first asked for.
func loadIndex(dbDir, ccDir string, logf func(string, ...any)) *index {
	read := func(skip func(string) bool, dirs ...string) *table {
		t, err := loadTable(skip, dirs...)
		if err != nil {
			logf("the firewall events' lists cannot be read whole: %v", err)
		}
		return t
	}
	in := func(dirs ...string) *table {
		for i, d := range dirs {
			dirs[i] = filepath.Join(dbDir, d)
		}
		return read(nil, dirs...)
	}
	return &index{
		classes: map[firewall.Action]*table{
			firewall.Block:  in("deny"),
			firewall.Permit: in("permit"),
			firewall.Match:  in("match", "match/generated"),
		},
		native:  in("native"),
		et:      in("ET"),
		country: sync.OnceValue(func() *table { return read(noCountry, ccDir) }),
	}
}

// noCountry is whether a list of the country folder is a continent's or a group's, which holds its countries' entries again.
func noCountry(name string) bool {
	for _, group := range []string{"Africa", "Antarctica", "Asia", "Europe", "North_America", "South_America", "Oceania",
		"Proxy_and_Satellite", "Top_Spammers"} {
		if strings.Contains(name, group) {
			return true
		}
	}
	return false
}

// loadTable reads the lists (*.txt) of dirs, folder by folder and by name, but for those skip names. A folder that is missing has
// none; what cannot be read is left out, and is the error.
func loadTable(skip func(string) bool, dirs ...string) (*table, error) {
	t := &table{}
	var errs []error
	for _, dir := range dirs {
		files, err := os.ReadDir(dir) // by name
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		for _, f := range files {
			name, ok := strings.CutSuffix(f.Name(), ".txt")
			if !ok || f.IsDir() || skip != nil && skip(name) {
				continue
			}
			if err := t.read(filepath.Join(dir, f.Name()), name); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for bits := range t.v4 {
		slices.Sort(t.v4[bits])
		t.v4[bits] = slices.Clip(t.v4[bits])
	}
	for bits := range t.v6 {
		slices.SortFunc(t.v6[bits], compare6)
		t.v6[bits] = slices.Clip(t.v6[bits])
	}
	return t, errors.Join(errs...)
}

// read adds one list's entries; a line that is no address or network is none.
func (t *table) read(path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	list := uint32(len(t.names))
	t.names = append(t.names, name)
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		addr, bits, ok := parseEntry(strings.TrimSpace(lines.Text()))
		if !ok {
			continue
		}
		if addr.Is4() {
			t.v4[bits] = append(t.v4[bits], key4(addr)|uint64(list))
		} else {
			t.v6[bits] = append(t.v6[bits], entry6{addr.As16(), list})
		}
	}
	return lines.Err()
}

// parseEntry is a list's entry as a table keeps it: the network, and its length, or one more than the longest for a bare address.
func parseEntry(s string) (addr netip.Addr, bits int, ok bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().Addr(), p.Bits(), true
	}
	a, err := netip.ParseAddr(s)
	return a, a.BitLen() + 1, err == nil && a.Zone() == ""
}

// has is whether the list name has entry.
func (t *table) has(name, entry string) bool {
	addr, bits, ok := parseEntry(entry)
	if !ok {
		return false
	}
	for i, n := range t.names { // two folders of one table may have a list of one name
		if n != name {
			continue
		}
		if addr.Is4() {
			_, ok = slices.BinarySearch(t.v4[bits], key4(addr)|uint64(i))
		} else {
			_, ok = slices.BinarySearchFunc(t.v6[bits], entry6{addr.As16(), uint32(i)}, compare6)
		}
		if ok {
			return true
		}
	}
	return false
}

func key4(a netip.Addr) uint64 {
	b := a.As4()
	return uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32
}

// exact is the last list that holds addr itself, "" when none does.
func (t *table) exact(addr netip.Addr) string {
	if _, last, ok := t.holders(addr, addr.BitLen()+1); ok {
		return t.names[last]
	}
	return ""
}

// network is the first list with a network that holds addr, and that network: the widest of them when the list has more.
func (t *table) network(addr netip.Addr) (name string, entry netip.Prefix) {
	found := uint32(len(t.names))
	for bits := range addr.BitLen() + 1 {
		p := netip.PrefixFrom(addr, bits).Masked()
		if first, _, ok := t.holders(p.Addr(), bits); ok && first < found {
			found, entry = first, p
		}
	}
	if !entry.IsValid() {
		return "", entry
	}
	return t.names[found], entry
}

// holders are the first and the last list with the entry addr among those of the length bits.
func (t *table) holders(addr netip.Addr, bits int) (first, last uint32, ok bool) {
	if addr.Is4() {
		entries, key := t.v4[bits], key4(addr)
		i, _ := slices.BinarySearch(entries, key)
		j, _ := slices.BinarySearch(entries, key|math.MaxUint32)
		if i == j {
			return 0, 0, false
		}
		return uint32(entries[i]), uint32(entries[j-1]), true
	}
	entries, key := t.v6[bits], addr.As16()
	i, _ := slices.BinarySearchFunc(entries, entry6{key, 0}, compare6)
	j, _ := slices.BinarySearchFunc(entries, entry6{key, ^uint32(0)}, compare6)
	if i == j {
		return 0, 0, false
	}
	return entries[i].list, entries[j-1].list, true
}

// continents are the GeoIP lists, whose rows name the country's list instead; pfB_PS is none of them, as it never was.
var continents = []string{"pfB_Africa", "pfB_Antarctica", "pfB_Asia", "pfB_Europe", "pfB_NAmerica", "pfB_Oceania", "pfB_SAmerica", "pfB_Top"}

// ofContinent is whether list, an alias, is one of those.
func ofContinent(list string) bool {
	return slices.Contains(continents, strings.TrimSuffix(strings.TrimSuffix(list, "_v4"), "_v6"))
}

// attribute is the feed, and the entry of it, that made a rule of list act on addr, or Unknown for both. As the log has always
// named them: the last list that holds the address itself, else the first one with a network around it, of which the widest is named; a
// /32 or /128 is a network. A feed whose name holds etHeader names the ET IQRisk category of the address, when it has one.
func (x *index) attribute(action firewall.Action, list, etHeader string, addr netip.Addr) (feed, entry string) {
	t := x.classes[action]
	if feed = cmp.Or(x.native.exact(addr), t.exact(addr)); feed != "" {
		entry = addr.String()
	} else {
		var name string
		var network netip.Prefix
		if ofContinent(list) {
			name, network = x.country().network(addr)
		} else if name, network = t.network(addr); name == "" {
			name, network = x.native.network(addr)
		}
		if name == "" {
			return unknown, unknown
		}
		feed, entry = name, network.String()
	}
	if etHeader != "" && strings.Contains(feed, etHeader) {
		if category := x.et.exact(addr); category != "" {
			return etHeader + ":" + category, addr.String()
		}
		if category, network := x.et.network(addr); category != "" {
			return etHeader + ":" + category, network.String()
		}
	}
	return feed, entry
}
