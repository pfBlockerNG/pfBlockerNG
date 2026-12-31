// issue #3848: what the decider serves without. DNS never goes down with a part of the decider, so each loss is kept, with the
// message the decider logged for it, for the gateway's control-socket status to list (the part names are that status's).
package decider

import (
	"cmp"
	"sync/atomic"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// DegradedPart is one part of the decider's work that it serves without, and why.
type DegradedPart struct {
	Part, Reason string
	reason.Why
}

func degradedPart(part string, why *reason.Reason) DegradedPart {
	return DegradedPart{part, why.Message, why.Why()}
}

// Why a part is lost (issue #6462).
var (
	snapshotMissing  = reason.New("dnsbl_snapshot_missing", "No DNSBL snapshot -- DNSBL not loaded: %s", "detail")
	snapshotPrevious = reason.New("dnsbl_snapshot_previous", "The previous DNSBL snapshot is served until the next Update: %s", "detail")
	snapshotUnusable = reason.New("dnsbl_snapshot_unusable",
		"No DNSBL snapshot -- clients get SERVFAIL until the next Update: %s; the previous one: %s", "detail", "previous")
	settingsMissing = reason.New("dnsbl_settings_missing",
		"No DNSBL settings from Core -- clients get SERVFAIL until the next Update: %s", "detail")
	settingsUnread     = reason.New("dnsbl_settings_unread", "Failed to read the DNSBL settings: %s", "detail")
	statisticsUnopened = reason.New("statistics_unopened", "Failed to open %s database", "database")
)

const (
	partDNSBL         = "dnsbl"          // no DNSBL build: nothing is blocked
	partDNSBLSettings = "dnsbl_settings" // Core's settings could not be read
	partStatistics    = "statistics"     // a stats database could not be opened
)

// lossReason is why one part of the module does not work: nil while it does. The databases open again after init, so it is atomic.
type lossReason = atomic.Pointer[reason.Reason]

// Degraded lists what the decider serves without now, in the order dnsbl, dnsbl_settings, statistics. dnsbl is while
// the live snapshot has no DNSBL build; a reload that fails after a good build leaves the last good snapshot, so it is not
// reported. Safe for any goroutine, also after Close.
func (f *Frontend) Degraded() []DegradedPart {
	var parts []DegradedPart
	if m := f.module; m != nil {
		if snap := m.snapshot.Load(); snap != nil && snap.dnsblUnbuilt != nil {
			parts = append(parts, degradedPart(partDNSBL, snap.dnsblUnbuilt))
		} else if snap != nil && snap.stale != nil {
			parts = append(parts, degradedPart(partDNSBL, snap.stale))
		}
		if why := m.settingsFailure.Load(); why != nil {
			parts = append(parts, degradedPart(partDNSBLSettings, why))
		}
		if why := cmp.Or(m.resolverDbFailure.Load(), m.dnsblDbFailure.Load()); why != nil {
			parts = append(parts, degradedPart(partStatistics, why))
		}
	}
	return parts
}
