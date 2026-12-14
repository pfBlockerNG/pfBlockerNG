package update

import (
	"cmp"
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
// every enabled feed of the Update's scope, oldest change first, with the time its copy last had new content
// (feedstage.ChangedStamp) and the server's Last-Modified. It prints on every Update that builds, de-duplication or not.
func (u *updater) lastUpdated() {
	feeds := worklist.Enabled(worklist.Input{Settings: u.snap, BlacklistDir: u.loop.DBDir}, u.scope())
	for _, s := range []struct {
		head, dir string
		dnsbl     bool
	}{{"IPv4/6", u.db("original"), false}, {"DNSBL", u.db("dnsbl"), true}} {
		var names []string
		for _, f := range feeds {
			if (f.Kind == "dnsbl") == s.dnsbl && feedstage.ValidName(f.Name) && !slices.Contains(names, f.Name) {
				names = append(names, f.Name)
			}
		}
		if len(names) > 0 {
			u.sinks.Line(false, "%s", lastUpdatedSummary(s.head, s.dir, names, cmp.Or(u.zone, time.Local)))
		}
	}
}

// lastUpdatedSummary is one summary of the feeds names in dir. A feed with no stamp comes first, as "none yet"; a stamp
// set where no change was seen reads "since <time>".
func lastUpdatedSummary(head, dir string, names []string, zone *time.Location) string {
	type row struct {
		name, changed, lastMod string
		at                     int64
	}
	at := func(secs int64) string { return time.Unix(secs, 0).In(zone).Format(time.DateTime) }
	rows := make([]row, 0, len(names))
	for _, name := range names {
		r := row{name: name, changed: "none yet", lastMod: "-"}
		if text, err := os.ReadFile(filepath.Join(dir, name+feedstage.ChangedStamp)); err == nil {
			secs, since := strings.CutSuffix(strings.TrimSpace(string(text)), " since")
			if n, err := strconv.ParseInt(secs, 10, 64); err == nil {
				r.at, r.changed = n, at(n)
				if since {
					r.changed = "since " + r.changed
				}
			}
		}
		if text, err := os.ReadFile(filepath.Join(dir, name+".orig.lastmod")); err == nil {
			if n, err := strconv.ParseInt(strings.TrimSpace(string(text)), 10, 64); err == nil && n > 0 {
				r.lastMod = at(n)
			}
		}
		rows = append(rows, r)
	}
	slices.SortStableFunc(rows, func(a, b row) int { return cmp.Compare(a.at, b.at) })
	var out strings.Builder
	out.WriteString("\n====================[ " + head + " Last Updated List Summary ]==============\n")
	w := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	w.Write([]byte("Feed\tLast new content\tServer Last-Modified\n"))
	for _, r := range rows {
		w.Write([]byte(r.name + "\t" + r.changed + "\t" + r.lastMod + "\n"))
	}
	w.Flush()
	return out.String()
}
