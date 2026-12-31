package forward

import (
	"encoding/binary"
	"sync/atomic"
	"time"

	"github.com/maypok86/otter/v2"
	"golang.org/x/net/dns/dnsmessage"
)

// cacheKey is what a cached reply answers (#4298): the question, the route that answered it, and the DO and CD bits, so that a
// DNSSEC client is never served a reply asked without them, and the RD and AD bits, which shape a reply and its flags (#6304). Whether
// the client has EDNS is not in it: the servers are asked the same, and forClient makes the client's reply.
type cacheKey struct {
	name          string // the question's name in wire form, ASCII lower case
	qtype, qclass uint16
	route         string
	do, cd        bool
	rd, ad        bool
	clears        uint64 // the cache's when the query came in, so that a reply that was on its way at a clear is not served after it
}

// cached is a raw upstream reply and how long it may be served from when it was stored.
type cached struct {
	wire     []byte
	lifetime time.Duration
}

// Clock is the cache's time: otter's, in Unix nanoseconds; nil is the wall clock.
type Clock interface{ NowNano() int64 }

// cache is the reply cache: bounded by size, each entry kept for min(its TTL, max) from when it was stored. A read never extends
// an entry, and a hit's TTLs follow the time it has left.
type cache struct {
	c      *otter.Cache[cacheKey, cached]
	max    time.Duration
	clears *atomic.Uint64 // how often it was cleared
	traced bool           // a trace's view of the router's cache: it reads without a mark, and stores nothing
}

// otterClock is Clock as otter takes it, with no periodic clean-up of its own: expired entries go as they are read or evicted.
type otterClock struct{ Clock }

func (otterClock) Tick(time.Duration) <-chan time.Time { return nil }

// newCache is a cache of size entries, each kept at most max; nil when either is zero (no caching).
func newCache(size int, max time.Duration, clock Clock) *cache {
	if size <= 0 || max <= 0 {
		return nil
	}
	o := &otter.Options[cacheKey, cached]{
		MaximumSize:      size,
		ExpiryCalculator: otter.ExpiryWritingFunc(func(e otter.Entry[cacheKey, cached]) time.Duration { return e.Value.lifetime }),
	}
	if clock != nil {
		o.Clock = otterClock{clock}
	}
	return &cache{c: otter.Must(o), max: max, clears: new(atomic.Uint64)}
}

// get is the reply cached for key, readied for query: query's id and question spelling, every TTL at most the time left; nil on a miss.
func (c *cache) get(key cacheKey, query []byte) []byte {
	read := c.c.GetEntry
	if c.traced {
		read = c.c.GetEntryQuietly
	}
	e, ok := read(key)
	if !ok {
		return nil
	}
	left := e.ExpiresAfter()
	if left <= 0 {
		return nil
	}
	reply := append([]byte(nil), e.Value.wire...)
	copy(reply, query[:2])
	if n := questionEnd(query); n > 0 && n <= len(reply) {
		copy(reply[12:n], query[12:n]) // the same name, maybe in another case (0x20)
	}
	capTTLs(reply, uint32((left+time.Second-1)/time.Second))
	return reply
}

// maxCached is the largest reply cached: the cache size counts replies, so this bounds its memory (10000 replies, about 40 MiB).
const maxCached = 4096

// put stores reply under key when it may be cached, for the least TTL of all its records and no longer than the MINIMUM of an SOA in
// its authority section, whatever its answer: NODATA may come with an alias (RFC 2308 2.2). NXDOMAIN and a reply with no answer need
// that SOA. SERVFAIL, REFUSED, a truncated reply, one without the question and one over maxCached bytes are never cached.
func (c *cache) put(key cacheKey, reply []byte) {
	if c.traced || len(reply) > maxCached {
		return
	}
	if ttl, ok := cacheTTL(reply); ok && ttl > 0 {
		c.c.Set(key, cached{wire: append([]byte(nil), reply...), lifetime: min(ttl, c.max)})
	}
}

// CacheStats is the reply cache's current occupancy and configured capacity.
type CacheStats struct {
	Entries int `json:"entries"`
	Max     int `json:"max"`
}

func (c *cache) clear() {
	c.clears.Add(1)
	c.c.InvalidateAll()
}

func (c *cache) stats() CacheStats {
	c.c.CleanUp()
	return CacheStats{Entries: c.c.EstimatedSize(), Max: int(c.c.GetMaximum())}
}

// cacheTTL is how long reply may be cached by its own records, and whether it may be at all.
func cacheTTL(reply []byte) (time.Duration, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || questionEnd(reply) == 0 || h.Truncated || (h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError) {
		return 0, false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return 0, false
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return 0, false
	}
	least := ^uint32(0)
	eachTTL(reply, func(ttl []byte) { least = min(least, binary.BigEndian.Uint32(ttl)) })
	kept, answered := time.Duration(least)*time.Second, h.RCode == dnsmessage.RCodeSuccess && len(answers) > 0
	for {
		rh, err := p.AuthorityHeader()
		if err != nil {
			return kept, answered // no SOA: a negative reply is not cached
		}
		if rh.Type != dnsmessage.TypeSOA {
			if err := p.SkipAuthority(); err != nil {
				return kept, answered
			}
			continue
		}
		soa, err := p.SOAResource()
		if err != nil {
			return kept, answered
		}
		return time.Duration(min(least, soa.MinTTL)) * time.Second, true
	}
}

// capTTLs lowers every TTL of wire's records to at most limit, in place.
func capTTLs(wire []byte, limit uint32) {
	eachTTL(wire, func(ttl []byte) {
		binary.BigEndian.PutUint32(ttl, min(limit, binary.BigEndian.Uint32(ttl)))
	})
}

// eachTTL calls do with the TTL field of each of wire's records, in every section. An OPT record has none: that field holds its flags.
func eachTTL(wire []byte, do func(ttl []byte)) {
	// The parser reports no offsets: walk the records by hand, after the question section
	off := questionEnd(wire)
	if off == 0 {
		return
	}
	count := int(binary.BigEndian.Uint16(wire[6:8])) + int(binary.BigEndian.Uint16(wire[8:10])) + int(binary.BigEndian.Uint16(wire[10:12]))
	for range count {
		off = skipName(wire, off)
		if off <= 0 || off+10 > len(wire) {
			return
		}
		typ := binary.BigEndian.Uint16(wire[off:])
		if typ != uint16(dnsmessage.TypeOPT) {
			do(wire[off+4 : off+8])
		}
		off += 10 + int(binary.BigEndian.Uint16(wire[off+8:]))
	}
}

// skipName is the offset after the (maybe compressed) name at off, or 0.
func skipName(wire []byte, off int) int {
	for off < len(wire) {
		l := int(wire[off])
		switch {
		case l == 0:
			return off + 1
		case l&0xc0 == 0xc0:
			return off + 2
		case l&0xc0 != 0:
			return 0
		}
		off += 1 + l
	}
	return 0
}

// keyOf is query's cache key on route, and whether query is one question that has one.
func keyOf(query []byte, route string) (cacheKey, bool) {
	var p dnsmessage.Parser
	if _, err := p.Start(query); err != nil {
		return cacheKey{}, false
	}
	qs, err := p.AllQuestions()
	n := questionEnd(query)
	if err != nil || len(qs) != 1 || n == 0 {
		return cacheKey{}, false
	}
	// in wire form, so that a hit's question is the query's byte for byte but for ASCII case
	key := cacheKey{name: foldASCII(query[12 : n-4]), qtype: uint16(qs[0].Type), qclass: uint16(qs[0].Class), route: route,
		cd: query[3]&0x10 != 0, rd: query[2]&0x01 != 0, ad: query[3]&0x20 != 0}
	if err := p.SkipAllAnswers(); err != nil {
		return key, true
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return key, true
	}
	for {
		rh, err := p.AdditionalHeader()
		if err != nil {
			return key, true
		}
		if rh.Type == dnsmessage.TypeOPT {
			key.do = rh.TTL&0x8000 != 0
			return key, true
		}
		if err := p.SkipAdditional(); err != nil {
			return key, true
		}
	}
}
