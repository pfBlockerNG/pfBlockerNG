package feedfetch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The Extras verbs of pfblockerng.php (:338-449): dc, dcc, bu, al, asn, asn_shell, bl and bls, each a row selection over
// the Extras table, a DownloadExtras run, its log and its exit code. The Core Updater runs them under its own lock, so
// pfb_extras_process_begin() has no counterpart here. uc, gc and ugc are the conversion's (#4034).

// ExtrasSettings is what the verbs read of Core's settings: the extras projection, policy/dnsbl's TOP1M switch and
// schedule's Blacklist providers. The secrets are held in memory only.
type ExtrasSettings struct {
	CountryProvider            string // where the country data comes from: "ipinfo", "ip2location", or MaxMind for any other
	ASNProvider                string // where the ASN data comes from: "ip2location", or IPinfo for any other
	MaxMindAccount, MaxMindKey string
	ASNToken                   string // IPinfo's, for the country data too
	IP2LocationToken           string // for both
	Top1M                      bool   // policy/dnsbl top1m
	Top1MProvider, Top1MToken  string
	Providers                  []BlacklistProvider // schedule's categoryProviders, in their order
	BlacklistEnabled           bool                // schedule's categoryUpdates: blacklist_enable set and not Disable
	PassTimeout                time.Duration       // extras passTimeoutSeconds, the limit of the downloads of one verb's run; zero is none
}

// BlacklistProvider is one of schedule's categoryProviders: Selected is that it is on and that a DNSBL group that is on uses a category of it.
type BlacklistProvider struct {
	ID, Title, Feed, Username, Password string
	Selected                            bool
}

// CountryDatabase is the name in the share of the country database that the provider in the settings serves.
func (s ExtrasSettings) CountryDatabase() string { return s.countryRow().File }

// CountryDownload is the name of its download.
func (s ExtrasSettings) CountryDownload() string { return s.countryRow().Download }

// CountryAccess tells that the settings have what that provider asks for.
func (s ExtrasSettings) CountryAccess() bool {
	switch s.CountryProvider {
	case "ipinfo":
		return s.ASNToken != ""
	case "ip2location":
		return s.IP2LocationToken != ""
	}
	return s.MaxMindAccount != "" && s.MaxMindKey != ""
}

// ASNAccess is CountryAccess for the provider of the ASN data.
func (s ExtrasSettings) ASNAccess() bool {
	if s.asnRow().IP2Location {
		return s.IP2LocationToken != ""
	}
	return s.ASNToken != ""
}

// ip2location is the address of a file of IP2Location's, the token of the account to follow.
const ip2location = "https://www.ip2location.com/download/?file=%s&token="

// ipinfoLite is the address of the one file that has IPinfo's country data and its ASN data, the token of the account to follow.
const ipinfoLite = "https://ipinfo.io/data/ipinfo_lite.mmdb?token="

// asnRow is the row of the ASN data. Whose it is, the database itself tells its readers, so both have one name.
func (s ExtrasSettings) asnRow() Extra {
	x := Extra{Kind: "asn", URL: ipinfoLite, Download: "asn.mmdb", File: "asn.mmdb"}
	if s.ASNProvider == "ip2location" {
		x.URL, x.IP2Location = fmt.Sprintf(ip2location, "DBASNLITEMMDB"), true
	}
	return x
}

func (s ExtrasSettings) countryRow() Extra {
	switch s.CountryProvider {
	case "ip2location":
		return Extra{Kind: "geoip", URL: fmt.Sprintf(ip2location, "DB1LITEMMDB"), Download: "ip2location_lite.mmdb", File: "ip2location_lite.mmdb", IP2Location: true}
	case "ipinfo":
		return Extra{Kind: "geoip", URL: ipinfoLite, Download: "ipinfo_lite.mmdb", File: "ipinfo_lite.mmdb"}
	}
	return Extra{Kind: "geoip", URL: "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz",
		Download: "GeoLite2-Country.tar.gz", File: "GeoLite2-Country.mmdb"}
}

// ExtrasVerb is one run of a verb.
type ExtrasVerb struct {
	Name string   // dc, dcc, bu, al, asn, asn_shell, bl or bls
	Args []string // what follows the verb on PHP's command line: "scheduled", then bl's comma-separated provider ids
	// GeoIPShare and DBDir are $pfb['geoipshare'] and $pfb['dbdir'], from the Core's flags.
	GeoIPShare, DBDir string
	Settings          ExtrasSettings
	Force             bool      // dcc: ExtrasConfig.Force
	Log               io.Writer // what PHP's pfb_logger() writes to extraslog, whatever its log type; nil discards it
	Errors            io.Writer // a failure's lines; nil: Log
	ASNTable          func(ctx context.Context, db string) bool
	// Convert is the former PHP pfblockerng_uc_countries(), which dc and dcc run after their download (#4034); nil converts nothing.
	Convert func(ctx context.Context) bool
}

// errPassTimeout is why the context of a pass ended at ExtrasSettings.PassTimeout.
var errPassTimeout = errors.New("the pass reached the Database download timeout")

// RunExtras runs the verb as pfblockerng.php does and returns its exit code with the run's result. A name that is not an
// Extras verb exits 1 without a download. A dcc that changed the TOP1M list reports it in the result (Top1MChanged); the
// caller starts the DNSBL update, which PHP's pfb_top1m_dispatch_if_changed() does for a dcc run by hand.
func (f *Fetcher) RunExtras(ctx context.Context, v ExtrasVerb) (int, ExtrasResult) {
	log := func(m string) {
		if v.Log != nil {
			io.WriteString(v.Log, m)
		}
	}
	fail := log
	if v.Errors != nil {
		fail = func(m string) { io.WriteString(v.Errors, m) }
	}
	if !slices.Contains([]string{"dc", "dcc", "bu", "al", "asn", "asn_shell", "bl", "bls"}, v.Name) {
		fail("\nUnknown Extras verb [ " + v.Name + " ]\n")
		return 1, ExtrasResult{OK: false}
	}
	extras := v.plan(fail)
	if len(extras) == 0 && v.Name != "dcc" { // dcc downloads an empty table, then converts (dc always has a row)
		return 0, ExtrasResult{OK: true}
	}
	pass := ctx
	if v.Settings.PassTimeout > 0 { // the downloads alone: the conversion of what they brought is local work (issue #6431)
		var cancel context.CancelFunc
		pass, cancel = context.WithTimeoutCause(ctx, v.Settings.PassTimeout, errPassTimeout)
		defer cancel()
	}
	log("\nDownload Process Starting\n")
	res := f.DownloadExtras(pass, v.config(), extras)
	for i, r := range res.Rows {
		if !r.OK {
			fail(fmt.Sprintf("\nFailed to Download %s [ stage=%s reason=%s detected=%s ]\n",
				cmp.Or(extras[i].File, extras[i].Download), r.Stage, r.Reason, r.Detected))
		}
	}
	if context.Cause(pass) == errPassTimeout && slices.ContainsFunc(res.Rows, func(r ExtrasRow) bool { return r.Stage == "aborted" }) {
		fail(fmt.Sprintf("\nDatabase download pass [ %s ] TIMED OUT after %gs and was stopped\n", v.Name, v.Settings.PassTimeout.Seconds()))
	}
	log("Download Process Ended\n\n")
	if v.Name == "bls" {
		log(res.Report)
	}
	return v.exit(ctx, res), res
}

// config is the run's transfer configuration: dcc alone runs the TOP1M change detector (pfblockerng.php:577).
func (v ExtrasVerb) config() ExtrasConfig {
	s := v.Settings
	return ExtrasConfig{DBDir: v.DBDir, MaxMindAccount: s.MaxMindAccount, MaxMindKey: s.MaxMindKey, ASNToken: s.ASNToken, IP2LocationToken: s.IP2LocationToken,
		Top1MToken: s.Top1MToken, ASNTable: v.ASNTable, Detect: v.Name == "dcc", Force: v.Force}
}

// plan is the verb's rows of the Extras table (pfblockerng.php:166-260 and its case), logging why a verb downloads
// nothing or a provider is skipped.
func (v ExtrasVerb) plan(log func(string)) []Extra {
	s := v.Settings
	country := s.countryRow()
	asn := s.asnRow()
	country.Dir, asn.Dir = v.GeoIPShare, v.GeoIPShare
	table := []Extra{
		country,
		{Kind: "top1m", URL: top1mProviderOf(s.Top1MProvider).url, Dir: v.DBDir, Download: "top-1m.csv.zip",
			File: "top-1m.csv", Provider: s.Top1MProvider},
		asn,
	}
	var keep []bool
	switch v.Name {
	case "dc":
		return table[:1]
	case "dcc":
		keep = []bool{s.CountryAccess(), s.Top1M, s.ASNAccess()}
	case "bu":
		if !s.CountryAccess() {
			log("\nTerminating the country data download: the credentials of its source are missing")
			return nil
		}
		return table[:1]
	case "al":
		return table[1:2]
	case "asn", "asn_shell":
		if !s.ASNAccess() {
			log("\n  ASN Token not defined. Terminating Download. ")
			return nil
		}
		return table[2:]
	case "bl", "bls":
		return v.blacklist(log)
	}
	var rows []Extra
	for i, k := range keep {
		if k {
			rows = append(rows, table[i])
		}
	}
	return rows
}

// csvArgument is PFB_FILTER_CSV (pfblockerng.inc:2331-2335).
var csvArgument = regexp.MustCompile(`^[a-zA-Z0-9,_-]+$`)

// blacklist is the Blacklist rows of pfblockerng.php:217-260: the providers bl's argument names, in the settings' order,
// on a box with a provider selected.
func (v ExtrasVerb) blacklist(log func(string)) []Extra {
	args := v.Args
	if len(args) > 0 && args[0] == "scheduled" {
		args = args[1:]
	}
	if len(args) == 0 || !csvArgument.MatchString(args[0]) ||
		!slices.ContainsFunc(v.Settings.Providers, func(p BlacklistProvider) bool { return p.Selected }) {
		return nil
	}
	ids := strings.Split(args[0], ",")
	var rows []Extra
	for _, p := range v.Settings.Providers {
		if !slices.Contains(ids, p.ID) {
			continue
		}
		name := archiveName(p.Feed)
		if p.ID == "ut1" { // keyed on the id, never the feed: the name decides the category folder (issue #2636)
			name = "ut1.tar.gz"
		}
		if name == "." || name == "/" || name == ".." || name == "" {
			log("\nBlacklist provider [ " + p.ID + " ] skipped: its feed names no file\n")
			continue
		}
		rows = append(rows, Extra{Kind: "blacklist", URL: p.Feed, Dir: v.DBDir, Download: name, File: name, Name: p.Title, Provider: p.ID,
			Username: p.Username, Password: p.Password})
	}
	var logged []string
	for _, id := range ids {
		known := slices.ContainsFunc(v.Settings.Providers, func(p BlacklistProvider) bool { return p.ID == id })
		if id != "" && !known && !slices.Contains(logged, id) {
			logged = append(logged, id)
			log("\nBlacklist provider [ " + id + " ] skipped: the settings hold no valid provider of that id\n")
		}
	}
	return rows
}

// archiveName is the last segment of the feed's path as written, as pathinfo() takes it, without the query or fragment
// that PHP keeps (a key in a name written to disk). A feed with no path names no file ("").
func archiveName(feed string) string {
	rest, _, _ := strings.Cut(feed, "#")
	rest, _, _ = strings.Cut(rest, "?")
	if _, after, ok := strings.Cut(rest, "://"); ok {
		rest = after
	}
	_, p, ok := strings.Cut(rest, "/") // past the authority, userinfo included
	if !ok {
		return ""
	}
	return path.Base("/" + p)
}

// exit is the verb's exit code (pfblockerng.php:374-386, :380-449), after dc and dcc's country conversion.
func (v ExtrasVerb) exit(ctx context.Context, res ExtrasResult) int {
	switch v.Name {
	case "dc", "dcc":
		// Any failed geoip row blocks the conversion, as PHP's maxmind_feed_error does: an aborted one is no MaxMind
		// error, but its data is not new either. A run whose context ended never succeeds and converts nothing.
		failed := res.MaxMindError || slices.ContainsFunc(res.Rows, func(r ExtrasRow) bool { return r.Kind == "geoip" && !r.OK })
		ended := ctx.Err() != nil
		ok := res.OK && !ended
		if !failed && !ended && v.Convert != nil {
			ok = v.Convert(ctx) && ok && ctx.Err() == nil // a run that ended during the conversion did not succeed
		}
		_, err := os.Stat(filepath.Join(v.DBDir, "geoip.update"))
		changed := len(v.Args) > 0 && v.Args[0] == "scheduled" && (res.Top1MChanged || err == nil)
		switch {
		case !ok && changed:
			return 3
		case !ok:
			return 1
		case changed:
			return 2
		}
	case "bl", "bls":
		if !res.OK {
			return 1
		}
	}
	return 0
}
