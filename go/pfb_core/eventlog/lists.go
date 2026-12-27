package eventlog

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// index is the published lists of one generation: which feed and which entry of it hold an address. An Update makes a new one.
type index struct {
	classes   map[firewall.Action]*table // the lists a rule of each action was made from, but for the native ones
	native    *table                     // those of every action
	et        *table                     // the ET IQRisk categories
	country   func() *table              // the countries' lists, read at their first use: only a continent's rule needs them
	groups    map[string]group           // by alias, as the rules have it: the feeds' lists it was made from
	published []published                // the lists of the aliases, by alias
	// the /24s that Reputation blocks, each with the aliases it does so for: none while it is off
	reputation map[netip.Prefix][]repAlias
	partial    atomic.Bool // a file of it could not be read
}

// published is one list the last Update published an alias from.
type published struct {
	alias string
	table *table
	list  uint32
	mark  string // Typed, Resolved or ""
}

// group is the lists of one group of feeds: their numbers in table, which its own class chose and not the rule's action, as the
// administrator's own rules may do anything with an alias.
type group struct {
	table *table
	lists []uint32 // sorted, never empty
	typed []uint32 // those of them that are Custom Sources
}

// groupsFile, beside the list folders, is what each alias of a group was made from, as the Update that published the lists wrote it
// (update.IPSets): {"pfB_A_v4": ["deny/A.A1_v4", "deny/A.Mine_v4 typed"]}, each Custom Source with its mark. An alias that is not there is of
// no group: a combined list's.
const groupsFile = "ip_lists.groups"

// The marks of a Custom Source: of what the administrator typed, or of the addresses of the domain names that they typed.
const (
	Typed    = "typed"
	Resolved = "resolved"
)

// table is the entries of some lists, in the lists' order. An IPv4 entry takes 8 bytes and an IPv6 one 20; a prefix trie (bart) took
// eight times the memory.
type table struct {
	names []string     // the lists' names, by the number an entry keeps
	files []string     // their files, without .txt: a feed's list has one for each group, "<group>.<name>" (issue #6119)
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
	x := &index{groups: map[string]group{}}
	read := func(skip func(string) bool, dirs ...string) *table {
		t, err := loadTable(skip, dirs...)
		if err != nil {
			x.partial.Store(true)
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
	x.classes = map[firewall.Action]*table{
		firewall.Block:  in("deny"),
		firewall.Permit: in("permit"),
		firewall.Match:  in("match", "match/generated"),
	}
	x.native, x.et = in("native"), in("ET")
	x.country = sync.OnceValue(func() *table { return read(noCountry, ccDir) })
	if err := x.readGroups(filepath.Join(dbDir, groupsFile)); err != nil && !errors.Is(err, fs.ErrNotExist) { // an earlier Core wrote none
		x.partial.Store(true)
		logf("the groups of the firewall events' lists cannot be read: %v", err)
	}
	if err := x.readReputation(filepath.Join(dbDir, reputationFile)); err != nil && !errors.Is(err, fs.ErrNotExist) { // there is none while Reputation is off
		x.partial.Store(true)
		logf("the entries that Reputation replaced cannot be read: %v", err)
	}
	return x
}

// readGroups reads the lists of each alias from path; one that was not read itself is left out. A continent's own list makes no group:
// its rows name the country instead.
func (x *index) readGroups(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var aliases map[string][]string
	if err := json.Unmarshal(b, &aliases); err != nil {
		return err
	}
	for _, alias := range slices.Sorted(maps.Keys(aliases)) {
		var g group
		for _, l := range aliases[alias] { // all of one folder
			l, mark, _ := strings.Cut(l, " ")
			folder, name, _ := strings.Cut(l, "/")
			if t := x.folder(folder); t != nil {
				if i := slices.Index(t.files, name); i >= 0 {
					if mark != "" {
						g.typed = append(g.typed, uint32(i))
					}
					x.published = append(x.published, published{alias, t, uint32(i), mark})
					if name != alias || !ofContinent(alias) {
						g.table, g.lists = t, append(g.lists, uint32(i))
					}
				}
			}
		}
		if g.table != nil {
			slices.Sort(g.lists)
			x.groups[alias] = g
		}
	}
	return nil
}

// folder is the lists of a class by its folder's name, nil for none.
func (x *index) folder(name string) *table {
	switch name {
	case "deny":
		return x.classes[firewall.Block]
	case "permit":
		return x.classes[firewall.Permit]
	case "match":
		return x.classes[firewall.Match]
	case "native":
		return x.native
	}
	return nil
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
	t.sort()
	return t, errors.Join(errs...)
}

// sort makes t, whose lists are all read, ready for the lookups.
func (t *table) sort() {
	for bits := range t.v4 {
		slices.Sort(t.v4[bits])
		t.v4[bits] = slices.Clip(t.v4[bits])
	}
	for bits := range t.v6 {
		slices.SortFunc(t.v6[bits], compare6)
		t.v6[bits] = slices.Clip(t.v6[bits])
	}
}

// feedName is the name of the feed whose list for one group is in file.
func feedName(file string) string { return file[strings.LastIndexByte(file, '.')+1:] }

// read adds one list's entries; a line that is no address or network is none.
func (t *table) read(path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	list := uint32(len(t.names))
	t.names, t.files = append(t.names, feedName(name)), append(t.files, name)
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		t.add(strings.TrimSpace(lines.Text()), list)
	}
	return lines.Err()
}

func (t *table) add(entry string, list uint32) {
	addr, bits, ok := parseEntry(entry)
	switch {
	case !ok:
	case addr.Is4():
		t.v4[bits] = append(t.v4[bits], key4(addr)|uint64(list))
	default:
		t.v6[bits] = append(t.v6[bits], entry6{addr.As16(), list})
	}
}

// parseEntry is a list's entry as a table keeps it: the network Core publishes for it, and its length, or one more than the longest
// for a bare address. An entry Core does not publish is none.
func parseEntry(s string) (addr netip.Addr, bits int, ok bool) {
	family := "ipv4"
	if strings.Contains(s, ":") {
		family = "ipv6"
	}
	p, err := apply.Network(s, family)
	if bits = p.Bits(); !strings.Contains(s, "/") {
		bits++
	}
	return p.Addr(), bits, err == nil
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

// The lookups below take the numbers of the lists to look in, sorted; nil: all.

// find is the list that holds addr, and its entry: the one exact names, else the one network does; "" for both when there is none.
func (t *table) find(addr netip.Addr, only []uint32) (name, entry string) {
	if name = t.exact(addr, only); name != "" {
		return name, addr.String()
	}
	return t.network(addr, only)
}

// exact is the last list that holds addr itself, "" when none does.
func (t *table) exact(addr netip.Addr, only []uint32) string {
	if _, last, ok := t.holders(addr, addr.BitLen()+1, only); ok {
		return t.names[last]
	}
	return ""
}

// network is the first list with a network that holds addr, and that network: the widest of them when the list has more.
func (t *table) network(addr netip.Addr, only []uint32) (name, entry string) {
	found := uint32(len(t.names))
	var widest netip.Prefix
	for bits := range addr.BitLen() + 1 {
		p := netip.PrefixFrom(addr, bits).Masked()
		if first, _, ok := t.holders(p.Addr(), bits, only); ok && first < found {
			found, widest = first, p
		}
	}
	if !widest.IsValid() {
		return "", ""
	}
	return t.names[found], widest.String()
}

// holders are the first and the last list with the entry addr among those of the length bits.
func (t *table) holders(addr netip.Addr, bits int, only []uint32) (first, last uint32, ok bool) {
	if addr.Is4() {
		entries, key := t.v4[bits], key4(addr)
		i, _ := slices.BinarySearch(entries, key)
		j, _ := slices.BinarySearch(entries, key|math.MaxUint32)
		return ends(entries[i:j], only, func(e uint64) uint32 { return uint32(e) })
	}
	entries, key := t.v6[bits], addr.As16()
	i, _ := slices.BinarySearchFunc(entries, entry6{key, 0}, compare6)
	j, _ := slices.BinarySearchFunc(entries, entry6{key, ^uint32(0)}, compare6)
	return ends(entries[i:j], only, func(e entry6) uint32 { return e.list })
}

// ends are the first and the last list of entries, which are in the lists' order, that is one of only.
func ends[E any](entries []E, only []uint32, list func(E) uint32) (first, last uint32, ok bool) {
	in := func(e E) bool {
		if only == nil {
			return true
		}
		_, ok := slices.BinarySearch(only, list(e))
		return ok
	}
	for len(entries) > 0 && !in(entries[0]) {
		entries = entries[1:]
	}
	if len(entries) == 0 {
		return 0, 0, false
	}
	for !in(entries[len(entries)-1]) {
		entries = entries[:len(entries)-1]
	}
	return list(entries[0]), list(entries[len(entries)-1]), true
}

// continents are the GeoIP lists, whose rows name the country's list instead; pfB_PS is none of them, as it never was.
var continents = []string{"pfB_Africa", "pfB_Antarctica", "pfB_Asia", "pfB_Europe", "pfB_NAmerica", "pfB_Oceania", "pfB_SAmerica", "pfB_Top"}

// ofContinent is whether list, an alias, is one of those.
func ofContinent(list string) bool {
	return slices.Contains(continents, strings.TrimSuffix(strings.TrimSuffix(list, "_v4"), "_v6"))
}

// attribute is the feed, and the entry of it, that made a rule of list act on addr, or Unknown for both, and the /24 that Reputation
// blocked (reputationOf). A feed whose name holds etHeader names the ET IQRisk category of the address, when it has one.
func (x *index) attribute(action firewall.Action, list, etHeader string, addr netip.Addr) (feed, entry, reputation string) {
	if now, _ := x.reputationOf(action, list, addr); now.Reputation != "" {
		feed, entry, reputation = now.Feed, now.Entry, now.Reputation
	} else if feed, entry, _ = x.find(action, list, addr); feed == "" {
		return unknown, unknown, ""
	}
	if etHeader != "" && feed != reputationFeed && strings.Contains(feed, etHeader) {
		if category, held := x.et.find(addr, nil); category != "" {
			return etHeader + ":" + category, held, reputation
		}
	}
	return feed, entry, reputation
}

// find is the feed's list that holds addr for a rule of list, its entry and the table it is in, all zero when none does. The lists of the
// rule's own group go first (#5133). Else, as the log has always named them, it is of all lists of the action the last that holds the
// address itself, else the first one with a network around it, of which the widest is named; a /32 or /128 is a network.
func (x *index) find(action firewall.Action, list string, addr netip.Addr) (feed, entry string, in *table) {
	if g, ok := x.groups[list]; ok {
		if feed, entry = g.table.find(addr, g.lists); feed != "" {
			return feed, entry, g.table
		}
	}
	tables := []*table{x.native, x.classes[action]}
	for _, t := range tables {
		if feed = t.exact(addr, nil); feed != "" {
			return feed, addr.String(), t
		}
	}
	tables[0], tables[1] = tables[1], tables[0]
	if ofContinent(list) {
		tables = []*table{x.country()}
	}
	for _, t := range tables {
		if feed, entry = t.network(addr, nil); feed != "" {
			return feed, entry, t
		}
	}
	return "", "", nil
}

// aliasOf is the first alias, the rule's own before any other, that the last Update published a list from which holds accepts: a list of
// the action or a native one, or one of the rule's own alias. "" when there is none.
func (x *index) aliasOf(action firewall.Action, own string, holds func(published) bool) string {
	first := ""
	for _, p := range x.published {
		switch {
		case p.alias != own && (first != "" || p.table != x.native && p.table != x.classes[action]) || !holds(p):
		case p.alias == own:
			return own
		default:
			first = p.alias
		}
	}
	return first
}
