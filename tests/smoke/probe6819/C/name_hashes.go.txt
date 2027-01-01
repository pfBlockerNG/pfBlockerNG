package decider

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/dchest/siphash"
)

// nameHash is the 128-bit SipHash-2-4 of a name, hashKey its random key.
type nameHash [2]uint64
type hashKey [2]uint64

// nameHashes are the tables of a loaded snapshot that the lists fill, each name as its 128-bit hash under a random key (issues #6776, #6819). Two
// names of one table with one hash are an error of add, except in the TOP1M set, which gives no value; names of different tables are not
// compared. The chances are in docs/misc/architecture-notes.md.
type nameHashes struct {
	key hashKey
	// data, zone and spared give an index in blocks: dataDB, zoneDB and top1mSpared. An index, unlike a pointer, is nothing for the
	// garbage collector to follow.
	data, zone, spared map[nameHash]uint32
	blocks             []*blockEntry
	white              map[nameHash]uint32 // gives an index in allows
	allows             []whiteEntry
	top1m              map[nameHash]struct{}
}

// hashAttempts is how many seeds a file is read with before it is refused.
const hashAttempts = 3

// newHashSeed is the key of a load; a test's seam.
var newHashSeed = func() (key hashKey) {
	var b [16]byte
	rand.Read(b[:]) // never fails
	return hashKey{binary.LittleEndian.Uint64(b[:8]), binary.LittleEndian.Uint64(b[8:])}
}

var errSameHash = errors.New("two names of a table share a hash")

func newNameHashes(key hashKey) *nameHashes {
	return &nameHashes{key: key, data: map[nameHash]uint32{}, zone: map[nameHash]uint32{}, spared: map[nameHash]uint32{},
		white: map[nameHash]uint32{}, top1m: map[nameHash]struct{}{}}
}

// hash copies name to the stack, as the library takes bytes only: no allocation up to the longest DNS name.
func (h *nameHashes) hash(name string) nameHash {
	var b [256]byte
	hi, lo := siphash.Hash128(h.key[0], h.key[1], append(b[:0], name...))
	return nameHash{hi, lo}
}

// add puts name in table, one of h's, with the index of its value.
func (h *nameHashes) add(table map[nameHash]uint32, name string, index int) error {
	hash := h.hash(name)
	if _, held := table[hash]; held {
		return errSameHash
	}
	table[hash] = uint32(index)
	return nil
}

// block is the payload of name in table, one of h's; nil for none.
func (h *nameHashes) block(table map[nameHash]uint32, name string) *blockEntry {
	if len(table) == 0 {
		return nil
	}
	if i, ok := table[h.hash(name)]; ok {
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
	i, ok := h.white[h.hash(name)]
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
	if _, ok := h.top1m[h.hash(name)]; ok {
		return true
	}
	rest, found := strings.CutPrefix(name, "www.")
	if !found {
		return false
	}
	_, ok := h.top1m[h.hash(rest)]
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
	for _, table := range []map[nameHash]uint32{h.data, h.zone} {
		for _, i := range table {
			if !seen[i] {
				seen[i] = true
				served = append(served, h.blocks[i])
			}
		}
	}
	return served
}
