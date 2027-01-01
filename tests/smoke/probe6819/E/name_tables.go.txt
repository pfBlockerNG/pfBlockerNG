package decider

import (
	"encoding/binary"
	"errors"
	"hash/maphash"
	"math"
	"math/bits"
	"strings"
)

// nameTable gives each of its names a number (issue #6819). body has the names without gaps, those of one group together, each as its
// length, its number and its text, and starts has where each group begins. Neither is anything for the garbage collector to follow.
type nameTable struct {
	seed   maphash.Seed // random, and only in memory: nobody can prepare names of one group
	starts []uint32     // one more than there are groups: the last is the length of body
	body   []byte
	names  int
	last   string // the name added last, while the table is filled
}

const (
	nameHead      = 5 // the bytes of an entry before its text
	namesPerGroup = 4 // on average
)

func newNameTable(names int) nameTable {
	return nameTable{seed: maphash.MakeSeed(), starts: make([]uint32, names/namesPerGroup+2)}
}

// group is the group of name, by its hash.
func (t *nameTable) group(name string) uint64 {
	group, _ := bits.Mul64(maphash.String(t.seed, name), uint64(len(t.starts)-1))
	return group
}

// add takes the names in order, all of them twice: before place it counts what each group needs, and after it writes each group from its
// end to its beginning. A name that is not after the last one, so also a second equal one, is an error.
func (t *nameTable) add(name string, number int) error {
	need := uint32(nameHead + len(name))
	if name <= t.last || len(name) > math.MaxUint8 {
		return errors.New("a table's names are not in order, or one is too long")
	}
	t.last = name
	start := &t.starts[t.group(name)]
	if t.body == nil {
		end := &t.starts[len(t.starts)-1]
		if *end > math.MaxUint32-need {
			return errors.New("a table of names is over 4 GiB")
		}
		*start, *end, t.names = *start+need, *end+need, t.names+1
		return nil
	}
	if *start < need {
		return errors.New("the file changed while it was read")
	}
	*start -= need
	entry := t.body[*start:]
	entry[0] = byte(len(name))
	binary.LittleEndian.PutUint32(entry[1:], uint32(number))
	copy(entry[nameHead:], name)
	return nil
}

// place makes room for the names counted: each start becomes the end of its group.
func (t *nameTable) place() {
	groups, end := t.starts[:len(t.starts)-1], uint32(0)
	for i, size := range groups {
		end += size
		groups[i] = end
	}
	t.body, t.last = make([]byte, end), ""
}

// find is the number of name.
func (t *nameTable) find(name string) (int, bool) {
	if len(t.body) == 0 {
		return 0, false
	}
	group := t.group(name)
	for rest := t.body[t.starts[group]:t.starts[group+1]]; len(rest) > 0; {
		end := nameHead + int(rest[0])
		if string(rest[nameHead:end]) == name {
			return int(binary.LittleEndian.Uint32(rest[1:])), true
		}
		rest = rest[end:]
	}
	return 0, false
}

// nameTables are the tables of a loaded snapshot that the lists fill.
type nameTables struct {
	data, zone, spared nameTable // give an index in blocks: dataDB, zoneDB and top1mSpared
	blocks             []*blockEntry
	white              nameTable // gives an index in allows
	allows             []whiteEntry
	top1m              nameTable // its numbers say nothing
}

// place is called between the two reads of the file.
func (l *nameTables) place() {
	l.allows = nil
	for _, t := range []*nameTable{&l.data, &l.zone, &l.spared, &l.white, &l.top1m} {
		t.place()
	}
}

// block is the payload of name in table, one of l's; nil for none.
func (l *nameTables) block(table *nameTable, name string) *blockEntry {
	if i, ok := table.find(name); ok {
		return l.blocks[i]
	}
	return nil
}

// dataEntry, zoneEntry and sparedEntry are the payloads of name; nil for none, and on a nil l.
func (l *nameTables) dataEntry(name string) *blockEntry {
	if l == nil {
		return nil
	}
	return l.block(&l.data, name)
}

func (l *nameTables) zoneEntry(name string) *blockEntry {
	if l == nil {
		return nil
	}
	return l.block(&l.zone, name)
}

func (l *nameTables) sparedEntry(name string) *blockEntry {
	if l == nil {
		return nil
	}
	return l.block(&l.spared, name)
}

// allow is the whitelist entry of name.
func (l *nameTables) allow(name string) (whiteEntry, bool) {
	if l == nil {
		return whiteEntry{}, false
	}
	i, ok := l.white.find(name)
	if !ok {
		return whiteEntry{}, false
	}
	return l.allows[i], true
}

// top1mLists is top1mListed of the loaded TOP1M set.
func (l *nameTables) top1mLists(name string) bool {
	if l == nil {
		return false
	}
	if _, ok := l.top1m.find(name); ok {
		return true
	}
	rest, found := strings.CutPrefix(name, "www.")
	if !found {
		return false
	}
	_, ok := l.top1m.find(rest)
	return ok
}

// counts are the numbers of exact, wildcard, spared, allowed and TOP1M names.
func (l *nameTables) counts() (data, zone, spared, white, top1m int) {
	if l == nil {
		return 0, 0, 0, 0, 0
	}
	return l.data.names, l.zone.names, l.spared.names, l.white.names, l.top1m.names
}

// served are the payloads that data and zone give, each once.
func (l *nameTables) served() []*blockEntry {
	if l == nil {
		return nil
	}
	var served []*blockEntry
	seen := make([]bool, len(l.blocks))
	for _, rest := range [][]byte{l.data.body, l.zone.body} {
		for ; len(rest) > 0; rest = rest[nameHead+int(rest[0]):] {
			if i := binary.LittleEndian.Uint32(rest[1:]); !seen[i] {
				seen[i] = true
				served = append(served, l.blocks[i])
			}
		}
	}
	return served
}
