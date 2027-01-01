package decider

import (
	"errors"
	"strings"
	"sync"

	"github.com/blevesearch/vellum"
)

// nameTable gives each of its names a number. fst holds the names whole, equal beginnings and endings once (issue #6819); it is built in
// memory from the names of a snapshot file, never read from one. It is nil in a table without names.
type nameTable struct {
	fst     *vellum.FST
	names   int
	readers sync.Pool // of *nameReader, so that a look-up allocates nothing
}

type nameReader struct {
	*vellum.Reader
	name []byte
}

// pieces is what was written to it, in pieces of 1 MiB. A bytes.Buffer doubles instead, which with 10 million names takes the peak of a
// load from 410 to 548 MiB, and copies tens of MiB at once, which holds queries up.
type pieces [][]byte

func (p *pieces) Write(b []byte) (int, error) {
	if n := len(*p); n == 0 || len((*p)[n-1])+len(b) > 1<<20 {
		*p = append(*p, make([]byte, 0, max(len(b), 1<<20)))
	}
	end := &(*p)[len(*p)-1]
	*end = append(*end, b...)
	return len(b), nil
}

// whole is all of it in one slice of exactly its size.
func (p pieces) whole() []byte {
	size := 0
	for _, piece := range p {
		size += len(piece)
	}
	all := make([]byte, 0, size)
	for _, piece := range p {
		all = append(all, piece...)
	}
	return all
}

// newNameTable is the table of the names that fill adds. They come in order: a name that is not after the last one, so also a second
// equal one, is an error.
func newNameTable(fill func(add func(name string, number int) error) error) (*nameTable, error) {
	t, out, last, key := &nameTable{}, pieces{}, "", []byte(nil)
	builder, err := vellum.New(&out, nil)
	if err != nil {
		return nil, err
	}
	if err := fill(func(name string, number int) error {
		if name <= last {
			return errors.New("a table's names are not in order")
		}
		t.names, last, key = t.names+1, name, append(key[:0], name...)
		return builder.Insert(key, uint64(number))
	}); err != nil || t.names == 0 {
		return t, err
	}
	if err := builder.Close(); err != nil {
		return nil, err
	}
	if t.fst, err = vellum.Load(out.whole()); err != nil {
		return nil, err
	}
	t.readers.New = func() any {
		reader, _ := t.fst.Reader() // it has no error to give
		return &nameReader{Reader: reader}
	}
	return t, nil
}

// find is the number of name.
func (t *nameTable) find(name string) (int, bool) {
	if t.fst == nil {
		return 0, false
	}
	r := t.readers.Get().(*nameReader)
	r.name = append(r.name[:0], name...)
	number, ok, _ := r.Get(r.name) // an error is of a damaged fst
	t.readers.Put(r)
	return int(number), ok
}

// nameTables are the tables of a loaded snapshot that the lists fill.
type nameTables struct {
	data, zone, spared *nameTable // give an index in blocks: dataDB, zoneDB and top1mSpared
	blocks             []*blockEntry
	served             []*blockEntry // those of blocks that data and zone give
	white              *nameTable    // gives an index in allows
	allows             []whiteEntry
	top1m              *nameTable // its numbers say nothing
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
	return l.block(l.data, name)
}

func (l *nameTables) zoneEntry(name string) *blockEntry {
	if l == nil {
		return nil
	}
	return l.block(l.zone, name)
}

func (l *nameTables) sparedEntry(name string) *blockEntry {
	if l == nil {
		return nil
	}
	return l.block(l.spared, name)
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

// servedBlocks are the payloads that data and zone give, each once.
func (l *nameTables) servedBlocks() []*blockEntry {
	if l == nil {
		return nil
	}
	return l.served
}
