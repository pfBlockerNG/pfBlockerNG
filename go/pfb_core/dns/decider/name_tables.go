package decider

import (
	"bytes"
	"io"
	"strings"
	"sync"

	"github.com/blevesearch/vellum"
)

// nameTable gives each of its names a number. fst holds the names whole, equal beginnings and endings once (issue #6819). It is nil in a
// table without names.
type nameTable struct {
	fst     *vellum.FST
	names   int
	readers sync.Pool // of *nameReader, so that a look-up allocates nothing
}

type nameReader struct {
	*vellum.Reader
	name []byte
}

// writeNameMap streams the file's map of names, which are sorted and each there once, directly to out; writes nothing without names.
func writeNameMap(out io.Writer, names []string, number func(name string) int) error {
	if len(names) == 0 {
		return nil
	}
	builder, err := vellum.New(out, nil)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := builder.Insert([]byte(name), uint64(number(name))); err != nil {
			_ = builder.Close()
			return err
		}
	}
	return builder.Close()
}

// nameMap is the file's map of names, which are sorted and each there once, to their numbers; empty without names.
func nameMap(names []string, number func(name string) int) ([]byte, error) {
	if len(names) == 0 {
		return nil, nil
	}
	var out bytes.Buffer
	if err := writeNameMap(&out, names, number); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// open has t answer from data, a map that nameMap made, in place. The caller has verified data: vellum does not.
func (t *nameTable) open(data []byte) (err error) {
	if len(data) == 0 {
		return nil
	}
	if t.fst, err = vellum.Load(data); err != nil {
		return err
	}
	t.names = t.fst.Len()
	t.readers.New = func() any {
		reader, _ := t.fst.Reader() // it has no error to give
		return &nameReader{Reader: reader}
	}
	return nil
}

// find is the number of name.
func (t *nameTable) find(name string) (uint64, bool) {
	if t.fst == nil {
		return 0, false
	}
	r := t.readers.Get().(*nameReader)
	r.name = append(r.name[:0], name...)
	number, ok, _ := r.Get(r.name) // an error is of a damaged fst
	t.readers.Put(r)
	return number, ok
}

// nameTables are the tables of a loaded snapshot that the lists fill.
type nameTables struct {
	data, zone, spared nameTable // give an index in blocks: dataDB, zoneDB and top1mSpared
	blocks             []*blockEntry
	served             []*blockEntry // those of blocks that data and zone give
	white              nameTable     // gives an index in allows
	allows             []whiteEntry
	top1m              nameTable // its numbers say nothing
}

// fileMaps are the tables in the order of snapshotHeader.Maps.
func (l *nameTables) fileMaps() [5]*nameTable {
	return [...]*nameTable{&l.data, &l.zone, &l.spared, &l.white, &l.top1m}
}

// block is the payload of name in table, one of l's; nil for none.
func (l *nameTables) block(table *nameTable, name string) *blockEntry {
	if i, ok := table.find(name); ok && i < uint64(len(l.blocks)) {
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
	if !ok || i >= uint64(len(l.allows)) {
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
