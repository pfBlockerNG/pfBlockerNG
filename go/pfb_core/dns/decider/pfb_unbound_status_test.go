// Tests for the decider's parse-stage status ledger (pfb_unbound.py pfb_py_status_open, pfb_py_status_close), held in
// memory since #4459.
package decider

import (
	"encoding/json"
	"sync"
	"testing"
	"time"
)

// statusModule is a module whose clock the test sets.
func statusModule(t *testing.T) *pfbUnbound {
	t.Helper()
	return modMust(t, t.TempDir())
}

// statusRead is the module's ledger as GetDNSStatus reports it: a JSON array of objects.
func statusRead(t *testing.T, m *pfbUnbound) []map[string]any {
	t.Helper()
	data, err := json.Marshal(m.pfbPyStatusEntries())
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatalf("ledger %q is not a JSON array of objects: %v", data, err)
	}
	return entries
}

func TestPfbPyStatusOpenCreatesOneEntry(t *testing.T) {
	m := statusModule(t)
	m.statusClock = func() int64 { return 1000 }

	m.pfbPyStatusOpen("dnsbl", "pfb_py_zone.txt", "parse", "boom")

	entries := statusRead(t, m)
	if len(entries) != 1 {
		t.Fatalf("entries = %v, want exactly one", entries)
	}
	want := map[string]any{
		"facility": "dnsbl", "item": "pfb_py_zone.txt", "stage": "parse", "message": "boom",
		"first_seen": float64(1000), "last_seen": float64(1000),
	}
	for key, value := range want {
		if entries[0][key] != value {
			t.Errorf("entry[%q] = %v, want %v", key, entries[0][key], value)
		}
	}
	if len(entries[0]) != len(want) {
		t.Errorf("entry = %v, want exactly the keys %v", entries[0], want)
	}
}

func TestPfbPyStatusReopeningARefreshesWithoutDuplicating(t *testing.T) {
	m := statusModule(t)
	now := int64(1000)
	m.statusClock = func() int64 { return now }

	m.pfbPyStatusOpen("dnsbl", "pfb_py_zone.txt", "parse", "first")
	now = 2000
	m.pfbPyStatusOpen("dnsbl", "pfb_py_zone.txt", "parse", "second")

	entries := statusRead(t, m)
	if len(entries) != 1 {
		t.Fatalf("entries = %v, want one: reopening the same key refreshes, never duplicates", entries)
	}
	if entries[0]["message"] != "second" || entries[0]["first_seen"] != float64(1000) || entries[0]["last_seen"] != float64(2000) {
		t.Errorf("entry = %v, want message second, first_seen 1000 (kept from the first open), last_seen 2000", entries[0])
	}

	// A key differing in any one of facility, item or stage is another entry.
	m.pfbPyStatusOpen("dnsbl", "pfb_py_zone.txt", "apply", "other stage")
	m.pfbPyStatusOpen("dnsbl", "pfb_py_data.txt", "parse", "other item")
	m.pfbPyStatusOpen("other", "pfb_py_zone.txt", "parse", "other facility")
	if got := len(statusRead(t, m)); got != 4 {
		t.Errorf("entries after three distinct keys = %d, want 4", got)
	}
}

func TestPfbPyStatusOpenDefaultsToTheRealClock(t *testing.T) {
	m := statusModule(t)

	before := time.Now().Unix()
	m.pfbPyStatusOpen("dnsbl", "x", "parse", "boom")
	after := time.Now().Unix()

	first, _ := statusRead(t, m)[0]["first_seen"].(float64)
	if int64(first) < before || int64(first) > after {
		t.Errorf("first_seen = %v, want within [%d, %d]", first, before, after)
	}
}

func TestPfbPyStatusCloseRemovesOnlyItsKey(t *testing.T) {
	m := statusModule(t)
	m.statusClock = func() int64 { return 1000 }
	m.pfbPyStatusOpen("dnsbl", "pfb_py_zone.txt", "parse", "boom")
	if got := len(statusRead(t, m)); got != 1 { // before-state: the entry is open, so the close is a real transition
		t.Fatalf("entries before the close = %d, want 1", got)
	}

	m.pfbPyStatusClose("dnsbl", "pfb_py_data.txt", "parse") // an unrelated key
	entries := statusRead(t, m)
	if len(entries) != 1 || entries[0]["item"] != "pfb_py_zone.txt" {
		t.Errorf("entries after closing an unrelated key = %v, want the zone entry kept", entries)
	}

	m.pfbPyStatusClose("dnsbl", "pfb_py_zone.txt", "parse")
	if entries := statusRead(t, m); len(entries) != 0 {
		t.Errorf("entries after the close = %v, want none ", entries)
	}
}

// Two concurrent opens for different keys must both survive.
func TestPfbPyStatusConcurrentOpensLoseNoUpdate(t *testing.T) {
	m := statusModule(t)
	m.statusClock = func() int64 { return 1000 }
	const writers = 16
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.pfbPyStatusOpen("dnsbl", string(rune('a'+i)), "parse", "boom")
		}()
	}
	wg.Wait()
	if got := len(statusRead(t, m)); got != writers {
		t.Errorf("entries after %d concurrent opens of different keys = %d, want %d", writers, got, writers)
	}
}
