package update

import (
	"cmp"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// Record is what the Updater's state keeps of its Updates for Core's metrics (issue #4974). The times are Unix seconds, 0 for
// never, of the last Update that was not an apply only, as pfSense times its passes: a start later than the end is an Update that
// runs or was cut short.
type Record struct {
	LastStart int64         `json:"lastStart,omitempty"`
	LastEnd   int64         `json:"lastEnd,omitempty"`
	Open      []OpenFailure `json:"openFailures,omitempty"` // what the applies inside the window left failed
}

// OpenFailure is one open failure, under the labels pfSense's status ledger gives it (pfb_outpost_issues()), but for a DNSBL group's
// custom list: that ledger files it under ip, whose Updates never build it.
type OpenFailure struct {
	Facility string `json:"facility"` // ip or dnsbl
	Item     string `json:"item"`
	Stage    string `json:"stage"`
}

// openFailure is the entry of an issue of resource at stage: an open apply entry is a table's, so Core's own is at core.
func openFailure(resource, stage string) OpenFailure {
	f := OpenFailure{"ip", resource, stage}
	for _, prefix := range []string{"dnsbl/", "feed/dnsbl:", "feed/custom:dnsbl:", "feed/blacklist:"} {
		if strings.HasPrefix(resource, prefix) {
			f.Facility = "dnsbl"
		}
	}
	if stage == "apply" {
		f.Stage = "core"
	}
	return f
}

// openFailures is each failure once: those kept, the Update's issues, and what the apply could not load, under its table's name.
func openFailures(kept []OpenFailure, issues []apply.Issue, failed []apply.Failure) []OpenFailure {
	open := slices.Clone(kept)
	for _, i := range issues {
		open = append(open, openFailure(i.Resource, i.Stage))
	}
	for _, f := range failed {
		alias, _ := apply.Alias(f.ID)
		open = append(open, OpenFailure{"ip", cmp.Or(alias, f.ID), f.Stage})
	}
	slices.SortFunc(open, func(a, b OpenFailure) int {
		return cmp.Or(cmp.Compare(a.Facility, b.Facility), cmp.Compare(a.Item, b.Item), cmp.Compare(a.Stage, b.Stage))
	})
	return slices.Compact(open)
}

// covers is whether the Update's scope builds and applies what f names: a dnsbl one the DNSBL and DNSBLIP's sets (applyPrefixes).
func (u *updater) covers(f OpenFailure) bool {
	switch u.scope() {
	case "ip":
		return f.Facility == "ip"
	case "dnsbl":
		return f.Facility == "dnsbl" || strings.HasPrefix(f.Item, apply.DNSBLIPPrefix) || f.Item == "pfB_DNSBLIP_v4" || f.Item == "pfB_DNSBLIP_v6"
	}
	return true
}

// ReadRecord is the record of the Updater's state in dir, as loadUpdaterState reads it.
func ReadRecord(dir string) (Record, error) {
	st, err := loadUpdaterState(dir)
	return st.Record, err
}

// begin records the start of an Update that does feed work. A record that cannot be written stops no Update.
func (u *updater) begin() {
	u.recorded = true
	if u.req.Trigger != "apply" {
		u.state.LastStart = u.started
		u.saveRecord()
	}
}

// finish records the end of the Update, however it ended, once begin ran.
func (u *updater) finish() {
	if !u.recorded {
		return
	}
	if u.req.Trigger != "apply" {
		u.state.LastEnd = max(loopNow().Unix(), u.started) // a clock set back never ends it before it started
	}
	u.leaveOpen()
	u.saveRecord()
}

// saveRecord writes the state for its record. A state that could not be read is left as it is until a stage has replaced it.
func (u *updater) saveRecord() {
	err := u.stateErr
	if err == nil || u.written != nil {
		err = u.saveState()
	}
	if err != nil {
		u.sinks.Line(true, "Core Updater: the times and the open failures of the Update are not recorded: %s\n", oneLine(err))
	}
}
