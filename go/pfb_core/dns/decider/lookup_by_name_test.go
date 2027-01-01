package decider

import (
	"fmt"
	"hash/maphash"
)

// findZoneMatch and whitelistLookupRule are the lookups in tables by name alone, which most tests build.
func findZoneMatch(qName string, zoneDB map[string]*blockEntry, top1mOff bool) (string, *blockEntry) {
	return zoneMatch(qName, zoneDB, nil, top1mOff)
}

func whitelistLookupRule(name string, whiteDB map[string]whiteEntry) (int, string) {
	return whiteRule(name, whiteDB, nil)
}

// named is s, a loaded snapshot, with its tables by name again: each name that like, a built one, has is looked up in the hashes, and
// equal payloads stay one. A name that s has and like has not shows as a key "+N more".
func named(s, like *snapshot) *snapshot {
	if s.hashes == nil {
		return s
	}
	out := *s
	out.hashes = nil
	top1m := map[string]struct{}{}
	for name := range like.top1m {
		if _, ok := s.hashes.top1m[maphash.String(s.hashes.seed, name)]; ok { // top1mLists also asks without "www."
			top1m[name] = struct{}{}
		}
	}
	_, _, _, white, listed := s.hashes.counts()
	if more := listed - len(top1m); more != 0 {
		top1m[fmt.Sprintf("+%d more", more)] = struct{}{}
	}
	out.top1m = top1m
	plain := map[*blockEntry]*blockEntry{}
	var payload func(e *blockEntry) *blockEntry
	payload = func(e *blockEntry) *blockEntry {
		if e == nil {
			return nil
		}
		if plain[e] == nil {
			c := *e
			if c.top1mHashes != nil {
				c.top1mHashes, c.top1m = nil, top1m
			}
			c.top1mFallback, c.apex = payload(e.top1mFallback), payload(e.apex)
			plain[e] = &c
		}
		return plain[e]
	}
	table := func(like map[string]*blockEntry, hashed map[uint64]uint32) map[string]*blockEntry {
		db := map[string]*blockEntry{}
		for name := range like {
			if e := s.hashes.block(hashed, name); e != nil {
				db[name] = payload(e)
			}
		}
		if more := len(hashed) - len(db); more != 0 {
			db[fmt.Sprintf("+%d more", more)] = nil
		}
		return db
	}
	out.dataDB, out.zoneDB = table(like.dataDB, s.hashes.data), table(like.zoneDB, s.hashes.zone)
	out.top1mSpared = table(like.top1mSpared, s.hashes.spared)
	out.whiteDB = map[string]whiteEntry{}
	for name := range like.whiteDB {
		if e, ok := s.hashes.allow(name); ok {
			out.whiteDB[name] = e
		}
	}
	if more := white - len(out.whiteDB); more != 0 {
		out.whiteDB[fmt.Sprintf("+%d more", more)] = whiteEntry{}
	}
	return &out
}
