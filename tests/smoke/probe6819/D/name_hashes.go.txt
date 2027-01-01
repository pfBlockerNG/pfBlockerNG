package decider

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/dchest/siphash"
)

// hashKey is the random key of the hashes of a load.
type hashKey [2]uint64

// nameHashes are the tables of a loaded snapshot that the lists fill, each name by 96 bits of its SipHash-2-4 under a random key (issues
// #6776, #6819): 64 are the key of the map, 32 a check in its value. Two names of one table with one hash are an error of add; names of different tables are not
// compared, and the check tells them apart. The chances are in docs/misc/architecture-notes.md.
type nameHashes struct {
	key hashKey
	// data, zone and spared give an index in blocks: dataDB, zoneDB and top1mSpared. An index, unlike a pointer, is nothing for the
	// garbage collector to follow.
	data, zone, spared map[uint64]checked
	blocks             []*blockEntry
	white              map[uint64]checked // gives an index in allows
	allows             []whiteEntry
	top1m              map[uint64]checked // its index has no meaning
}

// checked is the value of a name: an index, and the check of the name. Only the memory cost depends on the map's layout: beside a 64-bit key
// the check fills what is padding without it. Without that padding it would cost 4 bytes for each slot, 5 to 9 for each name.
type checked struct{ index, check uint32 }

// hashAttempts is how many seeds a file is read with before it is refused.
const hashAttempts = 3

// newHashSeed is the seed of a load; a test's seam.
var newHashSeed = func() hashKey {
	var b [16]byte
	rand.Read(b[:]) // never fails
	return hashKey{binary.LittleEndian.Uint64(b[:8]), binary.LittleEndian.Uint64(b[8:])}
}

var errSameHash = errors.New("two names of a table share a hash")

func newNameHashes(key hashKey) *nameHashes {
	return &nameHashes{key: key, data: map[uint64]checked{}, zone: map[uint64]checked{},
		spared: map[uint64]checked{}, white: map[uint64]checked{}, top1m: map[uint64]checked{}}
}

// add puts name in table, one of h's, with the index of its value.
func (h *nameHashes) add(table map[uint64]checked, name string, index int) error {
	hash, check := h.hash(name)
	if _, held := table[hash]; held {
		return errSameHash
	}
	table[hash] = checked{uint32(index), check}
	return nil
}

// hash is the key and the check of name. The library takes bytes only, so name is copied to the stack: no allocation up to the longest
// DNS name.
func (h *nameHashes) hash(name string) (key uint64, check uint32) {
	var b [256]byte
	key, rest := siphash.Hash128(h.key[0], h.key[1], append(b[:0], name...))
	return key, uint32(rest)
}

// find is the index that table, one of h's, gives for name.
func (h *nameHashes) find(table map[uint64]checked, name string) (uint32, bool) {
	if len(table) == 0 {
		return 0, false
	}
	key, check := h.hash(name)
	v, ok := table[key]
	return v.index, ok && v.check == check
}

// block is the payload of name in table, one of h's; nil for none.
func (h *nameHashes) block(table map[uint64]checked, name string) *blockEntry {
	if i, ok := h.find(table, name); ok {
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
	if h == nil {
		return whiteEntry{}, false
	}
	i, ok := h.find(h.white, name)
	if !ok {
		return whiteEntry{}, false
	}
	return h.allows[i], true
}

// top1mLists is top1mListed of the hashed TOP1M set.
func (h *nameHashes) top1mLists(name string) bool {
	if h == nil {
		return false
	}
	if _, ok := h.find(h.top1m, name); ok {
		return true
	}
	rest, found := strings.CutPrefix(name, "www.")
	if !found {
		return false
	}
	_, ok := h.find(h.top1m, rest)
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
	for _, table := range []map[uint64]checked{h.data, h.zone} {
		for _, v := range table {
			if !seen[v.index] {
				seen[v.index] = true
				served = append(served, h.blocks[v.index])
			}
		}
	}
	return served
}
