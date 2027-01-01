package decider

import (
	"errors"
	"hash/maphash"
	"strings"
)

// nameHashes are the tables of a loaded snapshot that the lists fill, each name as its 64-bit hash (issue #6776): a query brings the
// name, so none is stored. What Core adds while it runs, the temporary unlocks, is by name beside them (snapshot.whiteDB).
//
// For a uniform hash, a name that is not listed has the hash of a listed one with a chance of 1 in 2^64 for each listed name. The seed is
// random and only in memory, so whoever looks for such a name has nothing to search with. Two listed names of one hash are an error of
// add, and the file is read again with another seed; two TOP1M names may share one, for the set gives no value.
type nameHashes struct {
	seed maphash.Seed
	// data, zone and spared give an index in blocks: dataDB, zoneDB and top1mSpared. An index, unlike a pointer, is nothing for the
	// garbage collector to follow.
	data, zone, spared map[uint64]uint32
	blocks             []*blockEntry
	white              map[uint64]uint32 // gives an index in allows
	allows             []whiteEntry
	top1m              map[uint64]struct{}
}

// hashAttempts is how many seeds a file is read with before it is refused.
const hashAttempts = 3

// newHashSeed is the seed of a load; a test's seam.
var newHashSeed = maphash.MakeSeed

var errSameHash = errors.New("two names of a table share a hash")

func newNameHashes(seed maphash.Seed) *nameHashes {
	return &nameHashes{seed: seed, data: map[uint64]uint32{}, zone: map[uint64]uint32{}, spared: map[uint64]uint32{},
		white: map[uint64]uint32{}, top1m: map[uint64]struct{}{}}
}

// add puts name in table, one of h's, with the index of its value.
func (h *nameHashes) add(table map[uint64]uint32, name string, index int) error {
	hash := maphash.String(h.seed, name)
	if _, held := table[hash]; held {
		return errSameHash
	}
	table[hash] = uint32(index)
	return nil
}

// block is the payload of name in table, one of h's; nil for none.
func (h *nameHashes) block(table map[uint64]uint32, name string) *blockEntry {
	if len(table) == 0 {
		return nil
	}
	if i, ok := table[maphash.String(h.seed, name)]; ok {
		return h.blocks[i]
	}
	return nil
}

// dataEntry, zoneEntry and sparedEntry are the payloads of name; nil for none, and on a nil h.
func (h *nameHashes) dataEntry(name string) *blockEntry {
	if h == nil {
		return nil
	}
	return h.block(h.data, name)
}

func (h *nameHashes) zoneEntry(name string) *blockEntry {
	if h == nil {
		return nil
	}
	return h.block(h.zone, name)
}

func (h *nameHashes) sparedEntry(name string) *blockEntry {
	if h == nil {
		return nil
	}
	return h.block(h.spared, name)
}

// allow is the whitelist entry of name.
func (h *nameHashes) allow(name string) (whiteEntry, bool) {
	if h == nil || len(h.white) == 0 {
		return whiteEntry{}, false
	}
	i, ok := h.white[maphash.String(h.seed, name)]
	if !ok {
		return whiteEntry{}, false
	}
	return h.allows[i], true
}

// top1mLists is top1mListed of the hashed TOP1M set.
func (h *nameHashes) top1mLists(name string) bool {
	if h == nil || len(h.top1m) == 0 {
		return false
	}
	if _, ok := h.top1m[maphash.String(h.seed, name)]; ok {
		return true
	}
	rest, found := strings.CutPrefix(name, "www.")
	if !found {
		return false
	}
	_, ok := h.top1m[maphash.String(h.seed, rest)]
	return ok
}

// counts are the numbers of exact, wildcard, spared, allowed and TOP1M names.
func (h *nameHashes) counts() (data, zone, spared, white, top1m int) {
	if h == nil {
		return 0, 0, 0, 0, 0
	}
	return len(h.data), len(h.zone), len(h.spared), len(h.white), len(h.top1m)
}

// served are the payloads that data and zone give, each once.
func (h *nameHashes) served() []*blockEntry {
	if h == nil {
		return nil
	}
	var served []*blockEntry
	seen := make([]bool, len(h.blocks))
	for _, table := range []map[uint64]uint32{h.data, h.zone} {
		for _, i := range table {
			if !seen[i] {
				seen[i] = true
				served = append(served, h.blocks[i])
			}
		}
	}
	return served
}
