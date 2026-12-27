package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Extras is stage 5 of the Update loop (docs/specs/go-updater-pipeline.md §3): extra:dcc, then extra:bl, as today's
// pfb_core_update_scheduled() runs them (pfblockerng_extra.inc), each as the scheduled Extras verb. An Extra whose data
// is missing runs though the schedule did not name it, which folds in today's on-demand fetches: MaxMind
// (pfblockerng_apply.inc:3434-3439), TOP1M (pfb_top1m_refresh_needed()) and a Blacklist category never downloaded
// (apply.inc:2466-2520: the Blacklist enabled, the provider selected with a category, its folder missing or empty; only
// those providers are fetched). A manual Update can also ask for the data again (Redownload, issue #5906). Of a run for missing
// data only what is a check is reported, as the scheduler did not capture its id: MaxMind downloads that all succeeded, of the country
// data (#5863), and the archives of all selected Blacklist providers (#5886). The country conversion runs only when its source changed: after a
// new MaxMind download (the geoip.update
// marker the download leaves), when the country folder lacks its data or when the MaxMind locale changed (localeChanged). It is left out
// when there is neither MaxMind access nor a CSV to convert. CSVs left unconverted (feedfetch.GeoIPUnconverted: a conversion that failed,
// was stopped, or was skipped as the database download failed) are converted by the next due extra:dcc, whatever its downloads did. An
// extra:dcc that is not due, whose database download failed, converts the CSVs it downloaded only for Redownload or while the country lists
// are missing: a database that is missing and keeps failing would convert at every Update otherwise (issue #5899).
//
// geoip.update says that there is country data its consumers have not used: a download leaves it, and so does each conversion that
// succeeds, with or without a download. The stage never removes it: the continent sets and the geoip-format feeds read it later in the Update, as
// today (apply.inc:3844; removed at the end of the pass, :4282). The caller clears it with ClearGeoIPUpdate once those
// consumers have succeeded (sub-slice 9i). Ordering: the work list (stage 3) reads worklist.Input.GeoIPChanged before
// this stage sets ExtrasOutcome.GeoIPChanged, so the caller gives stage 3 the persisted marker's presence (a change
// an earlier Update converted and whose consumers have not yet succeeded), and this Update's own conversion reaches
// stages 11 and 12 through ExtrasOutcome.GeoIPChanged.
//
// Departure from today: the ISO list MaxMind's check reads is the country folder's .geoip_isos, not geoip.txt in the
// database folder (#4038, cutover row 2).
type Extras struct {
	// RunVerb runs one Extras verb: Fetcher.RunExtras.
	RunVerb func(ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult)
	// GeoIPShare and DBDir are $pfb['geoipshare'] and $pfb['dbdir']; CCDir is the country folder ($pfb['ccdir']).
	GeoIPShare, DBDir, CCDir string
	Settings                 feedfetch.ExtrasSettings
	Locale                   string                                    // the configured MaxMind locale (extras.maxmindLocale)
	Enabled                  bool                                      // pfBlockerNG is on ($pfb['enable']); off, extra:bl runs nothing
	Convert                  func(context.Context) bool                // the country conversion: geoip.Conversion.Run
	ASNTable                 func(ctx context.Context, db string) bool // makes the AS choices of a new ASN database: geoip.ASNTable.Run
	// Redownload is the scope whose Extras a manual Update downloads again, whether they are due or not (a forced download of all
	// data, issue #5906): MaxMind and ASN of the IP side, TOP1M and the Blacklist of the DNSBL side; "" none.
	Redownload string
	Log        io.Writer // the Extras log
	Errors     io.Writer // a failure's lines; nil: Log
}

// ExtrasOutcome is what stage 5 did.
type ExtrasOutcome struct {
	// The outcomes, in run order. Succeeded: an extra:dcc, due or not, whose MaxMind downloads all succeeded, whatever else
	// failed, and an extra:bl, due or not, that downloaded the archives of all selected providers or was told that they had not changed. Unchecked: a due extra:dcc that succeeded
	// without asking MaxMind, and a due extra:bl without a provider's archive (its feed names no file). Attempted: the other due ones, which failed or had nothing to run.
	Succeeded, Unchecked, Attempted []string
	// GeoIPChanged: the country conversion published new country lists (worklist.Input.GeoIPChanged, GeoSets.GeoIPChanged).
	GeoIPChanged bool
	// Changed: extra:dcc changed Extras data (today's $dcc_changed, worklist.Input.ExtrasChanged), or a country conversion succeeded.
	Changed bool
	// Rows are the downloads that ran, and Converted whether the last country conversion that ran succeeded; nil: none ran.
	Rows      []feedfetch.ExtrasRow
	Converted *bool
}

// Stage runs the Extras of due (schedule.ExtraPlan's ids), those whose data is missing and those Redownload asks for, extra:dcc
// first. A download that fails keeps its previous data and does not stop the stage; ExtrasOutcome says what is reported of each Extra.
func (x Extras) Stage(ctx context.Context, due []string) ExtrasOutcome {
	var out ExtrasOutcome
	convert := func(ctx context.Context) bool {
		ok := x.Convert(ctx)
		out.Converted = &ok
		if !ok {
			os.WriteFile(x.unconverted(), []byte(x.Locale), 0o644)
			return false
		}
		out.GeoIPChanged, out.Changed = true, true
		// The new lists count as new until their consumers have succeeded, as a download's do. Without that marker the next daily run
		// converts them again.
		if os.WriteFile(x.geoIPUpdate(), nil, 0o644) == nil {
			os.Remove(x.unconverted())
		}
		return true
	}
	marker := x.geoIPUpdate()
	for _, id := range []string{"extra:dcc", "extra:bl"} {
		isDue, settings, again := slices.Contains(due, id), x.Settings, false
		var providers []string // extra:bl's
		if id == "extra:bl" {
			if providers = x.blMissing(); isDue {
				providers = x.selected()
			} else if x.Redownload != "" && x.Redownload != "ip" && x.Settings.BlacklistEnabled {
				providers = x.selected()
				again = len(providers) > 0
			}
		} else if !isDue && x.Redownload != "" {
			var scoped feedfetch.ExtrasSettings
			if scoped, again = x.redownloaded(); again && !x.dccMissing() {
				settings = scoped
			}
		}
		if !isDue && !again && !(id == "extra:dcc" && x.dccMissing()) && !(id == "extra:bl" && len(providers) > 0) {
			continue
		}
		v := feedfetch.ExtrasVerb{Name: strings.TrimPrefix(id, "extra:"), Args: []string{"scheduled"}, GeoIPShare: x.GeoIPShare,
			DBDir: x.DBDir, Settings: settings, Force: again && x.Redownload != "ip", Log: x.Log, Errors: x.Errors, ASNTable: x.ASNTable}
		if id == "extra:bl" {
			if !x.Enabled || len(providers) == 0 {
				if isDue {
					out.Attempted = append(out.Attempted, id) // reported, or Core would ask again every quarter hour
				}
				continue
			}
			v.Args = append(v.Args, strings.Join(providers, ","))
		} else {
			v.Convert = func(ctx context.Context) bool {
				if !exists(marker) && !x.countriesMissing() || x.nothingToConvert() {
					return true
				}
				return x.Convert != nil && convert(ctx)
			}
		}
		code, res := x.RunVerb(ctx, v)
		out.Rows = append(out.Rows, res.Rows...)
		if id == "extra:dcc" && out.Converted == nil && x.Convert != nil && exists(x.unconverted()) && !x.nothingToConvert() &&
			(isDue || (again || x.countriesMissing()) &&
				slices.ContainsFunc(res.Rows, func(r feedfetch.ExtrasRow) bool { return r.Download == feedfetch.GeoIPCSV && r.OK })) {
			if x.Log != nil {
				fmt.Fprint(x.Log, "\n  The local MaxMind CSVs are not converted yet: converting the country lists from them\n")
			}
			convert(ctx)
		}
		out.Changed = out.Changed || id == "extra:dcc" && (code == 2 || code == 3)
		var checked bool
		if id == "extra:dcc" {
			checked = downloaded("geoip", "", res.Rows)
		} else {
			checked = !slices.ContainsFunc(x.selected(), func(p string) bool { return !downloaded("blacklist", p, res.Rows) })
		}
		switch {
		case checked:
			out.Succeeded = append(out.Succeeded, id)
		case !isDue:
		case code != 0 && code != 2:
			out.Attempted = append(out.Attempted, id)
		default:
			out.Unchecked = append(out.Unchecked, id)
		}
	}
	// #3977: a changed MaxMind locale converts the country lists again from the local CSVs, with no download.
	if recorded, changed := x.localeChanged(); changed && x.Convert != nil {
		if x.Log != nil {
			fmt.Fprintf(x.Log, "\n  MaxMind locale changed (%q to %q): converting the country lists again\n", recorded, x.Locale)
		}
		convert(ctx)
	}
	return out
}

// redownloaded is x.Settings with the sources of extra:dcc that Redownload's scope takes alone, and whether one is set up.
func (x Extras) redownloaded() (s feedfetch.ExtrasSettings, ok bool) {
	s = x.Settings
	if x.Redownload == "dnsbl" {
		s.MaxMindAccount, s.MaxMindKey, s.ASNToken = "", "", ""
	}
	s.Top1M = s.Top1M && x.Redownload != "ip"
	return s, s.MaxMindAccount != "" && s.MaxMindKey != "" || s.ASNToken != "" || s.Top1M
}

// downloaded: rows has downloads of kind and provider, and each one succeeded.
func downloaded(kind, provider string, rows []feedfetch.ExtrasRow) bool {
	ran := false
	for _, r := range rows {
		if r.Kind == kind && r.Provider == provider {
			if !r.OK {
				return false
			}
			ran = true
		}
	}
	return ran
}

// localeChanged: MaxMind is configured, the country lists are there, so are the CSVs the conversion reads (the Locations
// file of the configured locale, the English one for the continent names, and both Blocks files: without them it fails,
// and the next MaxMind download brings them),
// and the locale the lists record (.geoip_locale, written by the conversion; none for lists built before it was recorded) is
// not the configured one. A locale whose conversion failed waits for the daily run (issue #5899).
func (x Extras) localeChanged() (recorded string, changed bool) {
	if x.Settings.MaxMindAccount == "" || x.Settings.MaxMindKey == "" || x.countriesMissing() {
		return "", false
	}
	for _, csv := range []string{"GeoLite2-Country-Locations-" + x.Locale + ".csv", "GeoLite2-Country-Locations-en.csv",
		"GeoLite2-Country-Blocks-IPv4.csv", "GeoLite2-Country-Blocks-IPv6.csv"} {
		if !exists(filepath.Join(x.GeoIPShare, csv)) {
			return "", false
		}
	}
	b, _ := os.ReadFile(filepath.Join(x.CCDir, ".geoip_locale"))
	recorded = strings.TrimSpace(string(b))
	failed, err := os.ReadFile(x.unconverted())
	return recorded, recorded != x.Locale && (err != nil || string(failed) != x.Locale)
}

// ClearGeoIPUpdate removes geoip.update, the marker of country data (a download's or a conversion's) not yet consumed: the caller's, once the
// continent sets and the geoip-format feeds built from the new country lists have succeeded. No marker is no error.
func (x Extras) ClearGeoIPUpdate() error {
	if err := os.Remove(x.geoIPUpdate()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (x Extras) geoIPUpdate() string { return filepath.Join(x.DBDir, "geoip.update") }

// unconverted is feedfetch.GeoIPUnconverted; after a conversion that failed it holds the locale of that conversion.
func (x Extras) unconverted() string { return filepath.Join(x.GeoIPShare, feedfetch.GeoIPUnconverted) }

// countriesMissing: the country folder lacks the ISO list or the Top Spammers list the conversion publishes.
func (x Extras) countriesMissing() bool {
	return !exists(filepath.Join(x.CCDir, ".geoip_isos")) || !exists(filepath.Join(x.CCDir, "Top_Spammers_v4.info"))
}

// nothingToConvert: there is no MaxMind access to download with, and no GeoLite2 CSV in the share.
func (x Extras) nothingToConvert() bool {
	csvs, _ := filepath.Glob(filepath.Join(x.GeoIPShare, "GeoLite2-Country-*.csv"))
	return (x.Settings.MaxMindAccount == "" || x.Settings.MaxMindKey == "") && len(csvs) == 0
}

// dccMissing: MaxMind is configured and its data is missing (the Blocks CSV included), or TOP1M
// is on and its list or baseline is missing.
func (x Extras) dccMissing() bool {
	s := x.Settings
	maxmind := s.MaxMindAccount != "" && s.MaxMindKey != "" && (x.countriesMissing() ||
		!exists(filepath.Join(x.GeoIPShare, "GeoLite2-Country.mmdb")) ||
		!exists(filepath.Join(x.GeoIPShare, "GeoLite2-Country-Blocks-IPv4.csv")))
	top1m := s.Top1M && (!exists(filepath.Join(x.DBDir, "top-1m.csv")) || !exists(filepath.Join(x.DBDir, "top-1m.csv.zip.orig")))
	return maxmind || top1m
}

// blMissing is the selected Blacklist providers whose category folder is missing or empty, in settings order, when the
// Blacklist is enabled.
func (x Extras) blMissing() []string {
	if !x.Settings.BlacklistEnabled {
		return nil
	}
	var ids []string
	for _, id := range x.selected() {
		if entries, err := os.ReadDir(filepath.Join(x.DBDir, id)); err != nil || len(entries) == 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

// selected is the ids of the Blacklist providers selected with a category (not empty to PHP), in settings order.
func (x Extras) selected() []string {
	var ids []string
	for _, p := range x.Settings.Providers {
		if p.Selected && p.Categories != "" && p.Categories != "0" {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
