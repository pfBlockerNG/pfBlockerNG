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
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// Extras is stage 5 of the Update loop (docs/specs/go-updater-pipeline.md §3): extra:dcc, then extra:bl, as today's
// pfb_core_update_scheduled() runs them (pfblockerng_extra.inc), each as the scheduled Extras verb. An Extra whose data
// is missing runs though the schedule did not name it, which folds in today's on-demand fetches: MaxMind,
// IPinfo or IP2Location, as the settings choose (pfblockerng_apply.inc:3434-3439), TOP1M (pfb_top1m_refresh_needed()) and a Blacklist category never downloaded
// (apply.inc:2466-2520: the Blacklist enabled, a category of the provider in use, its folder missing or empty; only
// those providers are fetched). A manual Update can also ask for the data again (Redownload, issue #5906). Of a run for missing
// data only what is a check is reported, as the scheduler did not capture its id: a download of the country
// data that succeeded (#5863), and the archives of all selected Blacklist providers (#5886). The country conversion runs only when its source changed: after a
// new country download (the geoip.update
// marker the download leaves), when the country folder lacks its data or when the provider or the MaxMind locale changed (localeChanged). It
// is left out when there is neither access to the provider nor a database of it to convert. A database left unconverted (feedfetch.GeoIPUnconverted: a conversion
// that failed or was stopped), or whose lists are missing, is converted by the next due extra:dcc, whatever its downloads did (issue #5899);
// new country data whose pass ended at its limit before the conversion is converted in the same Update (issue #6431).
//
// geoip.update says that there is country data its consumers have not used: a download leaves it, and so does each conversion that
// succeeds, with or without a download. The stage never removes it: the continent sets and the geoip-format feeds read it later in the Update, as
// today (apply.inc:3844; removed at the end of the pass, :4282). The caller clears it with ClearGeoIPUpdate once those
// consumers have succeeded (sub-slice 9i). The caller looks for the marker before this stage runs (a change an earlier Update converted
// and whose consumers have not yet succeeded), for the continent sets. This Update's own conversion reaches them and the plan of the
// lists, which comes after this stage, through ExtrasOutcome.
//
// Departure from today: the ISO list MaxMind's check reads is the country folder's .geoip_isos, not geoip.txt in the
// database folder (#4038, cutover row 2).
type Extras struct {
	// RunVerb runs one Extras verb: Fetcher.RunExtras.
	RunVerb func(ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult)
	// GeoIPShare and DBDir are $pfb['geoipshare'] and $pfb['dbdir']; CCDir is the country folder ($pfb['ccdir']).
	GeoIPShare, DBDir, CCDir string
	Settings                 feedfetch.ExtrasSettings
	Locale                   string                                    // what the lists are to be made of: the configured MaxMind locale (extras.maxmindLocale), or geoip.IPinfo or geoip.IP2Location
	Enabled                  bool                                      // pfBlockerNG is on ($pfb['enable']); off, extra:bl runs nothing
	Convert                  func(context.Context) bool                // the country conversion: geoip.Conversion.Run
	ASNTable                 func(ctx context.Context, db string) bool // makes the AS choices of a new ASN database: geoip.ASNTable.Run
	// Redownload is the scope whose Extras a manual Update downloads again, whether they are due or not (a forced download of all
	// data, issue #5906): the country and ASN data of the IP side, TOP1M and the Blacklist of the DNSBL side; "" none.
	Redownload string
	Log        io.Writer // the Extras log
	Errors     io.Writer // a failure's lines; nil: Log
}

// ExtrasOutcome is what stage 5 did.
type ExtrasOutcome struct {
	// The outcomes, in run order. Succeeded: an extra:dcc, due or not, whose country download succeeded, whatever else
	// failed, and an extra:bl, due or not, that downloaded the archives of all selected providers or was told that they had not changed. Unchecked: a due extra:dcc that succeeded
	// without asking the provider of the country data, and a due extra:bl without a provider's archive (its feed names no file). Attempted: the other due ones, which failed or had nothing to run.
	Succeeded, Unchecked, Attempted []string
	// GeoIPChanged: the country conversion published new country lists (GeoSets.GeoIPChanged).
	GeoIPChanged bool
	// Changed: extra:dcc changed Extras data (today's $dcc_changed), or a country conversion succeeded.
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
		x.Settings.RemoveFormerCountrySource(x.GeoIPShare)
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
		// new data and no conversion ran: the pass ended at its limit between the two (issue #6431)
		fresh := downloaded("geoip", "", res.Rows)
		left := exists(x.database()) && (exists(x.unconverted()) || x.countriesMissing())
		if id == "extra:dcc" && out.Converted == nil && x.Convert != nil && left && (isDue || fresh) {
			if x.Log != nil {
				fmt.Fprint(x.Log, "\n  The local country database is not converted yet: converting the country lists from it\n")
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
	// #3977: a changed MaxMind locale converts the country lists again from the local database, with no download. So does a changed provider
	// (issue #291) whose database is there and was not converted.
	if recorded, changed := x.localeChanged(); changed && x.Convert != nil {
		if x.Log != nil {
			what := "MaxMind locale"
			if geoip.Lite(recorded) || geoip.Lite(x.Locale) {
				what = "country data"
			}
			fmt.Fprintf(x.Log, "\n  %s changed (%q to %q): converting the country lists again\n", what, recorded, x.Locale)
		}
		convert(ctx)
	}
	return out
}

// redownloaded is x.Settings with the sources of extra:dcc that Redownload's scope takes alone, and whether one is set up.
func (x Extras) redownloaded() (s feedfetch.ExtrasSettings, ok bool) {
	s = x.Settings
	if x.Redownload == "dnsbl" {
		s.MaxMindAccount, s.MaxMindKey, s.ASNToken, s.IP2LocationToken = "", "", "", ""
	}
	s.Top1M = s.Top1M && x.Redownload != "ip"
	return s, s.CountryAccess() || s.ASNAccess() || s.Top1M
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

// localeChanged: the provider is configured, the country lists are there, so is the database (without it the conversion fails, and the
// next download brings it), and what the lists record that they were made of (.geoip_locale, written by the conversion; none for lists built
// before it was recorded) is not Locale. A locale whose conversion failed waits for the daily run (issue #5899).
func (x Extras) localeChanged() (recorded string, changed bool) {
	if !x.Settings.CountryAccess() || x.countriesMissing() || !exists(x.database()) {
		return "", false
	}
	recorded = madeOf(x.CCDir)
	failed, err := os.ReadFile(x.unconverted())
	return recorded, recorded != x.Locale && (err != nil || string(failed) != x.Locale)
}

// madeOf is what the country lists in ccDir were made of: a locale of MaxMind's data, or geoip.IPinfo or geoip.IP2Location; "" when they do not say.
func madeOf(ccDir string) string {
	b, _ := os.ReadFile(filepath.Join(ccDir, ".geoip_locale"))
	return strings.TrimSpace(string(b))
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

// database is the provider's country database, which the conversion reads.
func (x Extras) database() string { return filepath.Join(x.GeoIPShare, x.Settings.CountryDatabase()) }

// nothingToConvert: there is no access to the provider to download with, and no database of it in the share.
func (x Extras) nothingToConvert() bool {
	return !x.Settings.CountryAccess() && !exists(x.database())
}

// dccMissing: the provider of the country data is configured and its data is missing, or TOP1M
// is on and its list or baseline is missing.
func (x Extras) dccMissing() bool {
	s := x.Settings
	countries := s.CountryAccess() && (x.countriesMissing() || !exists(x.database()))
	top1m := s.Top1M && (!exists(filepath.Join(x.DBDir, "top-1m.csv")) || !exists(filepath.Join(x.DBDir, "top-1m.csv.zip.orig")))
	return countries || top1m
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

// selected is the ids of the Blacklist providers that are on and have a category in use, in settings order.
func (x Extras) selected() []string {
	var ids []string
	for _, p := range x.Settings.Providers {
		if p.Selected {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
