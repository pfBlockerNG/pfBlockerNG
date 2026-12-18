package update

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
	Open      []OpenFailure `json:"openFailures,omitempty"` // what the last apply inside the window left failed
}

// OpenFailure is one open failure, under the labels pfSense's status ledger gives it (pfb_outpost_issues()).
type OpenFailure struct {
	Facility string `json:"facility"` // ip or dnsbl
	Item     string `json:"item"`
	Stage    string `json:"stage"`
}

// openFailure is the entry of an issue of resource at stage: an open apply entry is a table's, so Core's own is at core.
func openFailure(resource, stage string) OpenFailure {
	f := OpenFailure{"ip", resource, stage}
	for _, prefix := range []string{"dnsbl/", "feed/dnsbl:", "feed/blacklist:"} {
		if strings.HasPrefix(resource, prefix) {
			f.Facility = "dnsbl"
		}
	}
	if stage == "apply" {
		f.Stage = "core"
	}
	return f
}

// openFailures is each failure once: the Update's issues, and what the apply could not load, under its table's name.
func openFailures(issues []apply.Issue, failed []apply.Failure) []OpenFailure {
	var open []OpenFailure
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

// ReadRecord is the record of the Updater's state in dir, which it only reads: empty before the first Update, an error for a
// state that cannot be read.
func ReadRecord(dir string) (Record, error) {
	var rec Record
	b, err := os.ReadFile(filepath.Join(dir, updaterStateName))
	if errors.Is(err, fs.ErrNotExist) {
		return rec, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &rec)
	}
	if err != nil {
		return Record{}, fmt.Errorf("%s cannot be read: %w", updaterStateName, err)
	}
	return rec, nil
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
	u.saveRecord()
}

func (u *updater) saveRecord() {
	if err := u.saveState(); err != nil {
		u.sinks.Line(true, "Core Updater: the times of the Update are not recorded: %s\n", oneLine(err))
	}
}
