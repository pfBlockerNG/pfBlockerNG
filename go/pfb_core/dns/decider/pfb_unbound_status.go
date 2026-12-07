// The decider's status ledger (ADR-61): the open {facility, item, stage} entries, with their message and when each was first
// and last seen. The module only ever opens facility "dnsbl", stage "parse" (a snapshot file that did not load). It is held in
// memory and reported by Core's GetDNSStatus (#4459).
package decider

import (
	"slices"
	"time"
)

// LedgerEntry is one open entry of the status ledger.
type LedgerEntry struct {
	Facility  string `json:"facility"`
	Item      string `json:"item"`
	Stage     string `json:"stage"`
	Message   string `json:"message"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
}

// pfbPyStatusOpen opens, or refreshes, one {facility, item, stage} entry. Reopening an open key updates message and
// last_seen in place and keeps first_seen: it never duplicates the entry.
func (m *pfbUnbound) pfbPyStatusOpen(facility, item, stage, message string) {
	now := time.Now().Unix()
	if m.statusClock != nil {
		now = m.statusClock()
	}
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	for i, entry := range m.ledger {
		if entry.Facility == facility && entry.Item == item && entry.Stage == stage {
			m.ledger[i].Message, m.ledger[i].LastSeen = message, now
			return
		}
	}
	m.ledger = append(m.ledger, LedgerEntry{facility, item, stage, message, now, now})
}

// pfbPyStatusClose clears one {facility, item, stage} entry. Closing an absent key is a no-op.
func (m *pfbUnbound) pfbPyStatusClose(facility, item, stage string) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	m.ledger = slices.DeleteFunc(m.ledger, func(entry LedgerEntry) bool {
		return entry.Facility == facility && entry.Item == item && entry.Stage == stage
	})
}

// pfbPyStatusEntries is a copy of the open entries.
func (m *pfbUnbound) pfbPyStatusEntries() []LedgerEntry {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	return append([]LedgerEntry{}, m.ledger...)
}
