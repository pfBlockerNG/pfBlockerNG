package update

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

// lastUpdated is the closing report's Last Updated List Summaries (issue #4708; the former pfblockerng.sh closingprocess):
// every enabled feed, whatever the Update's scope, oldest change first, with the time its copy last had new content
// (feedstage.ChangedStamp) and the server's Last-Modified. It prints on every Update that builds, de-duplication or not.
func (u *updater) lastUpdated() {
	feeds := worklist.Enabled(worklist.Input{Settings: u.snap, BlacklistDir: u.loop.DBDir}, "both")
	for _, s := range []struct {
		head, dir string
		dnsbl     bool
	}{{"IPv4/6", u.db("original"), false}, {"DNSBL", u.db("dnsbl"), true}} {
		var names []string
		for _, f := range feeds {
			if (f.Kind == "dnsbl") == s.dnsbl && feedstage.ValidName(f.Name) {
				names = append(names, f.Name)
			}
		}
		if len(names) > 0 {
			u.sinks.Line(false, "%s", lastUpdatedSummary(s.head, s.dir, names, u.zone))
		}
	}
}

// lastUpdatedSummary is one summary of the feeds names in dir. A feed with no valid stamp shows its copy's modification
// time, marked "(file time)", one with only its parsed lists (put back after a reboot, issue #5002) theirs, and one with neither
// "none yet", first; a stamp set where no change was seen reads "since <time>".
func lastUpdatedSummary(head, dir string, names []string, zone *time.Location) string {
	type row struct {
		name, changed, lastMod string
		at                     int64
	}
	at := func(secs int64) string { return time.Unix(secs, 0).In(zone).Format(time.DateTime) }
	rows := make([]row, 0, len(names))
	for _, name := range names {
		r := row{name: name, changed: "none yet", lastMod: "-"}
		if info, err := os.Stat(filepath.Join(dir, name+".orig")); err == nil { // the files beside a copy that is gone describe nothing
			text, _ := os.ReadFile(filepath.Join(dir, name+feedstage.ChangedStamp))
			if secs, since, ok := feedstage.ParseStamp(string(text)); ok {
				r.at, r.changed = secs, at(secs)
				if since {
					r.changed = "since " + r.changed
				}
			} else {
				r.at = info.ModTime().Unix()
				r.changed = at(r.at) + " (file time)"
			}
			if text, err := os.ReadFile(filepath.Join(dir, name+".orig.lastmod")); err == nil {
				if n, err := strconv.ParseInt(strings.TrimSpace(string(text)), 10, 64); err == nil && n > 0 {
					r.lastMod = at(n)
				}
			}
		} else if lists, _ := filepath.Glob(filepath.Join(dir, name+".parsed.*")); len(lists) > 0 {
			if info, err := os.Stat(lists[0]); err == nil {
				r.at = info.ModTime().Unix()
				r.changed = at(r.at) + " (file time)"
			}
		}
		rows = append(rows, r)
	}
	slices.SortStableFunc(rows, func(a, b row) int { return cmp.Compare(a.at, b.at) })
	var out strings.Builder
	out.WriteString("\n====================[ " + head + " Last Updated List Summary ]==============\n")
	w := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Feed\tLast new content\tServer Last-Modified")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.name, r.changed, r.lastMod)
	}
	w.Flush()
	return out.String()
}
