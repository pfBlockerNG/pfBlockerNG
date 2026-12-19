package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/logtrim"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// coreLogs are the logs Core trims in its log folder (issue #4450): each takes its caps from the setting the PHP log of the
// same kind used (settings/maintenance logMaxLines<setting>, logMaxDays<setting>). Core writes its own pfblockerng.log,
// error.log and extras.log with no timestamps, so they take the line cap alone; the others hold their timestamp where the
// PHP log did. py_error.log has no setting: it takes the fixed fixedLogLines cap and no age cap. maxmind_ver has no caps.
var coreLogs = []struct {
	name, setting string // setting "": the fixed cap
	mode          logtrim.Mode
	event         bool // the event log appends to it, and is held while it is trimmed
}{
	{"pfblockerng.log", "Log", logtrim.Unstamped, false},
	{"error.log", "Errlog", logtrim.Unstamped, false},
	{"extras.log", "Extraslog", logtrim.Unstamped, false},
	{"dnsbl.log", "Dnslog", logtrim.Field1, false},
	{"dns_reply.log", "Dnsreplylog", logtrim.Field1, false},
	{"dnsbl_parsed_error.log", "DnsblParseErr", logtrim.Field0, false},
	{"ip_parsed_error.log", "IpParseErr", logtrim.Field0, false},
	{"ip_block.log", "IpBlocklog", logtrim.Field0, true}, // #4724, with the next three
	{"ip_permit.log", "IpPermitlog", logtrim.Field0, true},
	{"ip_match.log", "IpMatchlog", logtrim.Field0, true},
	{"unified.log", "Unilog", logtrim.Field1, true},
	{"py_error.log", "", logtrim.Unstamped, false}, // pfB-DNS's error rows, which can repeat per query
}

// fixedLogLines is the line cap of a log with no setting, the default of the logs that have one.
const fixedLogLines = 20000

// trimCoreLogs trims each of Core's logs in dir but the replaced ones with the caps settings/maintenance holds for it. A log that cannot be trimmed
// does not stop the others; their errors are returned together.
func trimCoreLogs(dir string, values map[string]any, now time.Time, hold func(func() error) error, replaced ...string) error {
	number := func(name string) int64 { n, _ := values[name].(int64); return n }
	var errs []error
	for _, l := range coreLogs {
		if slices.Contains(replaced, l.name) {
			continue
		}
		c := logtrim.Cap{Lines: number("logMaxLines" + l.setting), Days: number("logMaxDays" + l.setting), MarginPct: number("logTrimMarginPct")}
		if l.setting == "" {
			c.Lines, c.Days = fixedLogLines, 0
		}
		held := hold
		if !l.event {
			held = freely
		}
		if err := held(func() error { _, err := logtrim.Trim(filepath.Join(dir, l.name), c, l.mode, now); return err }); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", l.name, err))
		}
	}
	return errors.Join(errs...)
}

// replacedLogs are the row files that Core neither writes nor trims nor serves while the firewall events, or pfB-DNS's rows, go to a
// journal (#4980). The unified log has the rows of both.
func replacedLogs(firewall, dns bool) []string {
	var logs []string
	if firewall {
		logs = append(logs, "ip_block.log", "ip_permit.log", "ip_match.log")
	}
	if dns {
		logs = append(logs, "dnsbl.log", "dns_reply.log")
	}
	if firewall && dns {
		logs = append(logs, "unified.log")
	}
	return logs
}

// freely runs a trim that nothing has to wait for.
func freely(trim func() error) error { return trim() }

// withLogTrim runs the maintenance tick, then trims Core's logs under hold, the admission an Update takes (issue #4519 M2):
// while an Update runs the trim waits for the next tick, and no Update starts, so none appends, while a log is rewritten. Once
// Core is stopping (ctx ended) no trim starts. A failed trim is logged; the tick's own result is returned.
func withLogTrim(run func(context.Context) error, hold func(func() error) error, trim func() error, logf func(string, ...any)) func(context.Context) error {
	if run == nil || trim == nil {
		return run
	}
	return func(ctx context.Context) error {
		err := run(ctx)
		if ctx.Err() != nil {
			return err
		}
		if terr := hold(trim); terr != nil && !errors.Is(terr, update.ErrRunning) && !errors.Is(terr, update.ErrStopped) {
			logf("Core's logs could not be trimmed: %v", terr)
		}
		return err
	}
}

// logTrimmer is the trim of Core's logs in dir with the maintenance settings read last; nil without a log folder.
func logTrimmer(dir string, lanes *laneSettings) func() error {
	if dir == "" || lanes == nil || lanes.st == nil {
		return nil
	}
	return func() error {
		values, err := lanes.st.GetClear("maintenance")
		if err != nil {
			return err
		}
		hold := freely
		if lanes.events != nil {
			hold = lanes.events.Hold
		}
		return trimCoreLogs(dir, values, time.Now(), hold, lanes.replaced...)
	}
}
