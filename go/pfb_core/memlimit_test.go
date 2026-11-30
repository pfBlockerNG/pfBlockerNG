package main

import "testing"

// Core holds two DNSBL generations during a swap (#4303): a soft memory limit at half the box's RAM makes the collector work
// harder before the heap takes the rest of the box; with the RAM unknown there is nothing to size it from, and none is set.
func TestTheSoftMemoryLimitIsHalfTheBoxsRAMAndNoneWhenTheRAMIsUnknown(t *testing.T) {
	for _, c := range []struct {
		total uint64
		known bool
		limit int64
		set   bool
	}{
		{4 << 30, true, 2 << 30, true},
		{1 << 30, true, 512 << 20, true},
		{3, true, 1, true},
		{0, false, 0, false},
		{4 << 30, false, 0, false},
		{0, true, 0, false},
	} {
		if limit, set := memoryLimit(c.total, c.known); limit != c.limit || set != c.set {
			t.Errorf("memoryLimit(%d, %t) = %d, %t; want %d, %t", c.total, c.known, limit, set, c.limit, c.set)
		}
	}
}
