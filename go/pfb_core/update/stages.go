package update

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedplan"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// The stages of the loop after the snapshot (docs/specs/go-updater-pipeline.md section 3; issue #4038, sub-slice 9i). Each
// reuses the sub-slice that ports it: the work list (9d), the per-feed stage (9e), Extras and the continent sets (9f), the
// DNSBL build (9g), the IP sets (9h) and the apply contract (9b).

// loopProjections are the projections the loop reads of its snapshot, in clear.
var loopProjections = []string{"dns", "feeds/ipv4", "feeds/ipv6", "feeds/dnsbl", "feeds/geoip", "schedule", "ingest", "policy/ip",
	"policy/dnsbl", "policy/clients", "extras", "hooks", "credentials"}

// updaterStateName is the Core Updater's own state in Core's state folder: the lists that earlier Updates left
// to the apply, what the applies that ran to their end were last requested to load and remove (a dnsbl
// apply's DNSBLIP sets beside the others), whether an apply is owed since one failed or began to parse feeds again (issue #5909)
// and a firewall reload since one could not be launched (issue #4598: Core owns apply retries), the token of the settings file applied last, or none once supersede forgot it (issue #5713), and each feed's failed downloads on the day FailuresDay (local
// date), which the retry cap ingest.skipFeedLimit is compared with, the Record the metrics read, and the failures left open
// (issue #5121). It holds no setting.
const updaterStateName = "updater.json"

type updaterState struct {
	PendingFeeds     []string          `json:"pendingFeeds"` // the stems of the lists that changed since the last apply
	Requested        map[string]uint64 `json:"requested,omitempty"`
	RequestedRemoved []string          `json:"requestedRemoved,omitempty"`
	ApplyOwed        bool              `json:"applyOwed,omitempty"`
	ReloadOwed       bool              `json:"reloadOwed,omitempty"`
	FailuresDay      string            `json:"failuresDay,omitempty"`
	Failures         map[string]int    `json:"failures,omitempty"` // feed name -> failed downloads on FailuresDay
	Unmade           []string          `json:"unmade,omitempty"`   // feedplan.Input.Unmade, on FailuresDay
	AppliedToken     string            `json:"appliedToken,omitempty"`
	Record
	OpenWork []openWork `json:"openWork,omitempty"` // what GetUpdateFailures answers
}

// loadUpdaterState is the Updater's state in dir, which it only reads: empty before the first Update, and with the error for one
// that cannot be read.
func loadUpdaterState(dir string) (updaterState, error) {
	var st updaterState
	b, err := os.ReadFile(filepath.Join(dir, updaterStateName))
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if err != nil {
		return updaterState{}, fmt.Errorf("%s cannot be read: %w", updaterStateName, err)
	}
	return st, nil
}

// readUpdaterState is the Updater's state in dir; a missing or unreadable one is empty: a change no Update built left its
// baseline's validators as they were, so the next check finds it again.
func readUpdaterState(dir string) updaterState {
	st, _ := loadUpdaterState(dir)
	return st
}

// ApplyOwed reports whether the Updater's state in dir records an apply as owed: one failed (a firewall reload it did not launch
// included), or an Update began to parse saved downloads again after a changed setting (issue #5909), and none of both scopes
// has made that good since. The next quarter hour's Update then does what an apply does (issue #6095).
func ApplyOwed(dir string) bool {
	return readUpdaterState(dir).ApplyOwed
}

// PendingApply reports whether the platform holds a change that waits for an apply: as the settings adapter answers it, or for
// a settings file as FilePending finds it.
func PendingApply(dir string, st *settings.Store) bool {
	return st.PendingApply() || FilePending(dir, st)
}

// FilePending reports whether the settings file st read holds a token other than the one the Updater's state in dir records as
// applied last (issue #5713). A state that cannot be read records none: one apply more, never a lost change.
func FilePending(dir string, st *settings.Store) bool {
	token := st.FileToken()
	return token != "" && token != readUpdaterState(dir).AppliedToken
}

// lockState takes the lock of the Updater's state in dir, which a reset and the Updater's own saves take around their read
// and write, so that neither loses the other's change (owner, 2026-11-26). Closing the file releases it.
func lockState(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, updaterStateName+".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// ResetFailures clears every feed's failed downloads counted today in the Updater's state in dir, so the next Update that
// comes to a feed (its next scheduled run, a manual one, or the next quarter hour's for a missing download) fetches it instead of
// skipping it at the retry cap (issue #4257, "Clear Failed Downloads"). It clears the feeds tried in vain today (Unmade) too. The
// Updater's other state is kept, and a state with neither is not written. A state that
// does not exist is left so; one that cannot be read is an error, never replaced. A reset may come while an Update runs:
// under the state's lock, the Update adds only its own failures to what it then finds (saveState).
func ResetFailures(dir string) error {
	path := filepath.Join(dir, updaterStateName)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil // nothing counted, and no lock file left behind
	}
	lock, err := lockState(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st updaterState
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("%s cannot be read: %w", updaterStateName, err)
	}
	if len(st.Failures) == 0 && len(st.Unmade) == 0 {
		return nil
	}
	st.Failures, st.Unmade, st.FailuresDay = nil, nil, ""
	out, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeList(path, string(out))
}

// clock is the time now.
func (l *Loop) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// db is a path under the package's database folder.
func (u *updater) db(names ...string) string {
	return filepath.Join(append([]string{u.loop.DBDir}, names...)...)
}

func (u *updater) ccDir() string { return u.loop.ccDir() }

func (l *Loop) ccDir() string { return cmp.Or(l.CCDir, filepath.Join(l.GeoIPDir, "cc")) }

// openLog opens a log of the log folder for appending, as the main log is opened, and closes it when the loop ends;
// without a log folder it is nil, which discards.
func (u *updater) openLog(name string) (io.Writer, error) {
	if u.loop.LogDir == "" {
		return nil, nil
	}
	f, err := openMainLog(filepath.Join(u.loop.LogDir, name))
	if err != nil {
		return nil, err
	}
	u.closers = append(u.closers, f)
	return f, nil
}

// workList is stage 3: the paths, the snapshot's projections, the Updater's state and the stages the work runs on. The
// decision itself is stage 6's, which probes: it needs the Extras of stage 5 first.
func (u *updater) workList() error {
	for _, p := range []struct{ flag, path string }{{"--resource-dir", u.loop.ResourceDir}, {"--db-dir", u.loop.DBDir},
		{"--geoip-dir", u.loop.GeoIPDir}} {
		if p.path == "" {
			return fmt.Errorf("the loop needs %s: the %s path is not set", p.flag, strings.TrimPrefix(p.flag, "--"))
		}
	}
	if u.loop.ShareDir == "" {
		return errors.New("the loop needs Core's share, which Core could not find: see its start in the log")
	}
	if u.program == "" {
		return errors.New("the loop needs the apply program (--update-cmd)")
	}
	// issue #4450: the list folders and the GeoIP share are Core's to make; the package makes the database folder only
	for _, d := range []string{u.db("original"), u.db("dnsbl"), u.db("deny"), u.db("permit"), u.db("match", "generated"),
		u.db("native"), u.db("ET"), u.loop.GeoIPDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("the folder %s was not made: %w", d, err)
		}
	}
	u.snap = map[string]map[string]any{}
	for _, id := range loopProjections {
		v, err := u.settings.GetClear(id)
		if err != nil {
			return err
		}
		u.snap[id] = v
	}
	u.shared = sharedLists{set: feedset.Read(u.snap, u.loop.DBDir), moves: feedset.Moves(u.settings.FeedIDs(), u.snap)}
	u.did("bypass-list")
	switch clients, _, err := u.settings.BypassMigrated(); { // Core stores it once it serves this Update's snapshot
	case err != nil:
		issue := apply.Issue{Resource: "dnsbl", Stage: "apply", Code: "bypass_migration_refused",
			Message: "the DNSBL bypass list cannot become a Group Policy, and goes on as it is until the User Groups and Group Policies leave room for it: " + oneLine(err)}
		u.issues = append(u.issues, issue)
		u.did("bypass-list", u.buildFailures([]apply.Issue{issue})...)
	case clients != nil:
		u.snap["policy/clients"], u.migrates = clients, settingText(rows(clients["policies"])[0], "name")
	}
	u.state, u.stateErr = loadUpdaterState(u.stateDir)
	u.shared.moveFailures(u.state.OpenWork)
	u.pending = u.state.PendingFeeds
	u.begin()
	u.geoMarker = exists(u.db("geoip.update"))
	u.store = resources.Open(u.loop.ResourceDir)
	logs := map[string]*io.Writer{"error.log": &u.errors, "extras.log": &u.extrasLog, "ip_parsed_error.log": &u.ipParseLog,
		"dnsbl_parsed_error.log": &u.dnsblParseLog}
	for name, w := range logs {
		var err error
		if *w, err = u.openLog(name); err != nil {
			return fmt.Errorf("the log %s cannot be used: %w", name, err)
		}
	}
	extrasErrors := u.extrasLog
	if u.service != nil {
		u.errors, u.extrasLog = u.sinks.Errors, u.service.Entries("extras", false)
		u.ipParseLog, u.dnsblParseLog = u.service.Entries("ip_parse_error", false), u.service.Entries("dnsbl_parse_error", false)
		extrasErrors = u.service.Entries("extras", true)
	}
	u.sinks.Errors = u.errors
	if err := u.moveDNSBLOrig(); err != nil {
		return err
	}
	if err := u.moveLists(); err != nil { // PHP's copies are in by now, by their names of before
		return err
	}
	fetcher, err := u.fetcher()
	if err != nil {
		return err
	}
	u.shared.stage = u.listStage(fetcher)
	// An Adblock feed keeps a hostname only under an ICANN TLD of the shipped PSL (pfb_psl_icann_tlds(), issue #4272).
	if u.shared.stage.ICANN, err = feedparse.LoadICANNTLDs(filepath.Join(u.loop.ShareDir, "dnsbl_psl")); err != nil {
		u.sinks.Line(true, "\n  [ dnsbl_psl ] unreadable (%s): Adblock feeds keep no hostnames, hosts lines or hostname masks\n", oneLine(err))
	} else if u.shared.stage.ICANN.Len() == 0 {
		u.sinks.Line(true, "\n  [ dnsbl_psl ] has no ICANN TLDs: Adblock feeds keep no hostnames, hosts lines or hostname masks\n")
	}
	if err := u.startVariants(); err != nil {
		return err
	}
	now, locale, extras := time.Now(), settingText(u.snap["extras"], "maxmindLocale"), extrasSettings(u.snap)
	if geoip.Lite(extras.CountryProvider) {
		locale = extras.CountryProvider
	}
	u.extras = Extras{
		RunVerb: func(ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
			if u.loop.extrasRun != nil {
				return u.loop.extrasRun(fetcher, ctx, v)
			}
			return fetcher.RunExtras(ctx, v)
		},
		GeoIPShare: u.loop.GeoIPDir, DBDir: u.loop.DBDir, CCDir: u.ccDir(), Settings: extras, Enabled: true,
		Locale: locale,
		Convert: geoip.Conversion{DB: filepath.Join(u.loop.GeoIPDir, extras.CountryDatabase()), CCDir: u.ccDir(), LogDir: cmp.Or(u.loop.LogDir, u.loop.GeoIPDir),
			Locale: locale, Now: now, Log: u.extrasLog, Errors: extrasErrors}.Run,
		ASNTable: u.asnConversion(now).Run,
		Log:      u.extrasLog, Errors: extrasErrors,
	}
	if u.req.Reach == "all" {
		u.extras.Redownload = u.scope()
	}
	return nil
}

// asnConversion makes the ASN choices file of an ASN database, logging to the Extras and error logs.
func (u *updater) asnConversion(now time.Time) geoip.ASNTable {
	return geoip.ASNTable{Table: u.loop.ASNTable, Now: now, Log: u.extrasLog, ErrLog: u.errors}
}

// lineWriter is the main log and the transcript, as one writer.
func (u *updater) lineWriter() io.Writer {
	if u.service != nil {
		return u.service.Stream("update", u.sinks.Transcript)
	}
	var ws []io.Writer
	for _, w := range []io.Writer{u.sinks.Log, u.sinks.Transcript} {
		if w != nil {
			ws = append(ws, w)
		}
	}
	return io.MultiWriter(ws...)
}

// FeedPolicy is the feed-host policy of the ingest and schedule projections: what a download vets a feed source against,
// and the feed edit page's check with it (issue #4510). The country folder holds the lists geoip-format feeds read as local
// files; a Blacklist provider's folder is a local folder its categories are read from.
func (l *Loop) FeedPolicy(ingest, schedule map[string]any) feedfetch.Policy {
	p := feedfetch.Policy{NoFilter: !flag(ingest, "feedHostFilter"), LocalDirs: []string{l.ccDir()}}
	if l.link.Linked() {
		p.Local = l.localFeed
	}
	for _, r := range rows(schedule["categoryProviders"]) {
		if id := str(r, "id"); id != "" && !strings.ContainsAny(id, "/.") {
			p.LocalDirs = append(p.LocalDirs, filepath.Join(l.DBDir, id))
		}
	}
	for _, r := range rows(ingest["feedHostAllowlist"]) {
		if prefix, err := netip.ParsePrefix(str(r, "cidr")); err == nil {
			p.Allow = append(p.Allow, prefix)
		} else if addr, err := netip.ParseAddr(str(r, "cidr")); err == nil {
			p.Allow = append(p.Allow, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	for _, r := range rows(ingest["selfAddresses"]) {
		if addr, err := netip.ParseAddr(str(r, "address")); err == nil {
			p.Self = append(p.Self, addr)
		}
	}
	return p
}

// localFeed has the Outpost's localfeed job write the bytes of the local feed url names to w (#4454): the driver holds the
// folders a local feed may sit in and reads no file that Core could not. The error is the job's own reason when it gave one.
func (l *Loop) localFeed(ctx context.Context, url string, w io.Writer) error {
	var stderr bytes.Buffer
	cmd := process.CommandContext(ctx, process.JobPrefix+"localfeed", url)
	cmd.Stdout, cmd.Stderr = w, &stderr
	defer l.link.WithLink(cmd)()
	if err := cmd.Run(); err != nil {
		if reason := process.JobReason(stderr.String()); reason != "" {
			return errors.New(reason)
		}
		return fmt.Errorf("the Outpost's localfeed job: %w", err)
	}
	return nil
}

// fetcher is the transfer configuration of the snapshot: the feed-host policy, the proxy and ET IQRisk (carried from
// fetcherFor on the #3977 branch).
func (u *updater) fetcher() (*feedfetch.Fetcher, error) {
	ingest, policy := u.snap["ingest"], u.snap["policy/ip"]
	f := &feedfetch.Fetcher{Policy: u.loop.FeedPolicy(ingest, u.snap["schedule"]), Lookup: u.loop.lookup,
		UserAgent: u.loop.UserAgent, RsyncBin: u.loop.RsyncBin, ProxyUnusable: flag(ingest, "proxyUnusable"), Sanity: flag(ingest, "feedSanity"),
		ASNDB: filepath.Join(u.loop.GeoIPDir, "asn.mmdb"), ETDir: u.db("ET"), ETMatchFile: u.db("match", "generated", "pfB_Match_ET_v4.txt")}
	var err error
	if f.Proxy, err = Proxy(ingest); err != nil {
		return nil, err
	}
	for _, r := range rows(policy["etBlock"]) {
		f.ETBlock = append(f.ETBlock, str(r, "category"))
	}
	for _, r := range rows(policy["etMatch"]) {
		f.ETMatch = append(f.ETMatch, str(r, "category"))
	}
	return f, nil
}

// Proxy is the proxy of the ingest settings, with its login, or nil.
func Proxy(ingest map[string]any) (*url.URL, error) {
	proxy := str(ingest, "proxyUrl")
	if proxy == "" {
		return nil, nil
	}
	p, err := url.Parse(proxy)
	if err != nil {
		return nil, errors.New("the configured proxy is not a URL")
	}
	if user, password := str(ingest, "proxyUser"), str(ingest, "proxyPassword"); user != "" || password != "" {
		p.User = url.UserPassword(user, password)
	}
	return p, nil
}

// extrasSettings is what the Extras verbs read of the snapshot.
func extrasSettings(snap map[string]map[string]any) feedfetch.ExtrasSettings {
	x, sched := snap["extras"], snap["schedule"]
	s := feedfetch.ExtrasSettings{CountryProvider: str(x, "countryProvider"), MaxMindAccount: str(x, "maxmindAccount"), MaxMindKey: str(x, "maxmindKey"),
		ASNProvider: str(x, "asnProvider"), ASNToken: str(x, "ipinfoToken"), IP2LocationToken: str(x, "ip2locationToken"), Top1M: flag(snap["policy/dnsbl"], "top1m"),
		Top1MProvider: str(x, "top1mProvider"), Top1MToken: str(x, "top1mToken"), BlacklistEnabled: flag(sched, "categoryUpdates"),
		PassTimeout: time.Duration(num(x, "passTimeoutSeconds")) * time.Second}
	s.Top1M = s.Top1M || slices.ContainsFunc(rows(snap["policy/clients"]["policies"]), func(p map[string]any) bool { return flag(p, "enabled") && str(p, "top1m") == "on" })
	used := map[string]bool{}
	for _, l := range feedset.Read(snap, "").Lists {
		if provider, _, ok := strings.Cut(l.Ref, "/"); ok && l.Origin == feedset.Category {
			used[provider] = true
		}
	}
	for _, p := range rows(sched["categoryProviders"]) {
		s.Providers = append(s.Providers, feedfetch.BlacklistProvider{ID: str(p, "id"), Title: str(p, "title"), Feed: str(p, "feed"),
			Username: str(p, "username"), Password: str(p, "password"), Selected: used[str(p, "id")]})
	}
	return s
}

// hookTrigger is the PFB_TRIGGER an Update gives its hooks, the values the former PHP pass gave them: a manual Update is update,
// its Force Reload (force parse) force-reload; an apply Update is update too; any other Update is cron.
func (u *updater) hookTrigger() string {
	switch {
	case u.req.Trigger == "manual" && u.req.Force == "parse":
		return "force-reload"
	case u.req.Trigger == "manual" && (u.req.Force == "none" || u.req.Force == ""), u.req.Trigger == "apply":
		return "update"
	}
	return "cron"
}

func (u *updater) hooks(ctx context.Context, when string, vars map[string]string) {
	if !u.loop.link.Linked() { // the Outpost runs the shell and Python ones, from its own hook folder (#4452)
		return
	}
	vars["TRIGGER"] = u.hookTrigger()
	runner := hooks.Runner{Dir: u.loop.HookDir, Log: u.sinks.Log, Errors: u.errors, Transcript: u.sinks.Transcript,
		Hold: u.lock, Credentials: hooks.Sets(u.snap["credentials"]), Link: u.loop.link}
	runner.Run(ctx, when, hooks.Rows(u.snap["hooks"]), hooks.Context{Lifecycle: u.req.Lifecycle, PkgOp: u.req.PkgOp, Vars: vars})
}

// preHook is stage 4, where today's pass fires it: at its top, so only when a pass runs (not when nothing is due).
func (u *updater) preHook() error {
	if u.building {
		u.hooks(context.Background(), "pre", map[string]string{})
	}
	return nil
}

// outcome is stage 17: one result line of version 1 written as soon as it is known, so that an Updater that dies keeps
// what it reported (#4002). The lines add up in update.log.result.
func (u *updater) outcome(line Result) error {
	b, err := json.Marshal(struct {
		Version    int               `json:"version"`
		Outcomes   map[string]string `json:"outcomes"`
		Attempted  []string          `json:"attempted,omitempty"`
		GeoIPReady *bool             `json:"geoipReady,omitempty"`
		Checked    []string          `json:"checked,omitempty"`
	}{protocolVersion, line.Outcomes, line.Attempted, line.GeoIPReady, line.Checked})
	if err == nil {
		_, err = u.result.Write(append(b, '\n'))
	}
	return err
}

// extrasStage is stage 5. GeoIP is reported ready once the stage has run: its conversion ran or was not needed.
func (u *updater) extrasStage() error {
	if u.req.Trigger != "apply" {
		u.extrasOut = u.extras.Stage(context.Background(), u.req.Extras)
		u.didExtras(u.extrasOut)
	}
	line := Result{Outcomes: map[string]string{}, Attempted: u.extrasOut.Attempted, GeoIPReady: new(true),
		Checked: u.extrasOut.Succeeded}
	for _, id := range u.extrasOut.Succeeded {
		line.Outcomes[id] = feedplan.Done
	}
	for _, id := range u.extrasOut.Unchecked {
		line.Outcomes[id] = feedplan.Settled // completes the occurrence and leaves the last check's time
	}
	if line.Attempted == nil {
		line.Attempted = []string{}
	}
	return u.outcome(line)
}

// top1mWhitelist builds pfbalexawhitelist.txt from top-1m.csv before each DNSBL build that reads it (TOP1M on), as the
// former PHP pass did (#4522); a build that fails keeps the previous whitelist, and without one it is an issue
// of the Update too, since TOP1M then permits nothing (#6791).
func (u *updater) top1mWhitelist() {
	const work = "dnsbl/top1m"
	u.did(work)
	p := u.snap["policy/dnsbl"]
	if !flag(p, "top1m") {
		return
	}
	res := feedfetch.Top1MWhitelist(feedfetch.Top1MWhitelistConfig{DBDir: u.loop.DBDir, Provider: u.extras.Settings.Top1MProvider,
		Inclusions: settingItems(p["top1mInclusions"], "tld"), Count: num(p, "top1mCount")})
	if !res.Published {
		u.sinks.Line(true, "Core Updater: TOP1M whitelist not rebuilt: %s\n", res.Reason)
		message := "the last TOP1M whitelist stays: " + res.Reason
		if _, err := os.Stat(u.db("pfbalexawhitelist.txt")); errors.Is(err, fs.ErrNotExist) {
			message = "there is no TOP1M whitelist, so TOP1M permits nothing: " + res.Reason
			u.issues = append(u.issues, apply.Issue{Resource: work, Stage: "parse", Code: "top1m_whitelist_failed", Message: message})
		}
		u.did(work, Failure{Resource: work, Stage: "parse", Code: "top1m_whitelist_failed", Message: message})
	}
}

// zone is the zone the days are counted in.
func (l *Loop) zone() (*time.Location, error) {
	if l.Zoneinfo == "" {
		return time.Local, nil
	}
	b, err := os.ReadFile(l.Zoneinfo)
	var zone *time.Location
	if err == nil {
		zone, err = time.LoadLocationFromTZData("", b)
	}
	if err != nil {
		return nil, fmt.Errorf("the zone file cannot be read: %w", err)
	}
	return zone, nil
}

// DownloadMissing reports whether a scheduled Update that loop starts now, with the Updater's state in dir, has a list to run though none is
// due (feedplan.Owed). What cannot be read reports none.
func DownloadMissing(dir string, loop *Loop, st *settings.Store) bool {
	snap := map[string]map[string]any{}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl", "credentials", "ingest", "schedule"} {
		v, err := st.GetClear(id)
		if err != nil {
			return false
		}
		snap[id] = v
	}
	state, err := loadUpdaterState(dir)
	if err != nil {
		return false
	}
	zone, err := loop.zone()
	if err != nil {
		return false
	}
	if state.FailuresDay != loop.clock().In(zone).Format(time.DateOnly) {
		state.Failures, state.Unmade = nil, nil
	}
	return feedplan.Owed(feedplan.Input{Trigger: "scheduled", Set: feedset.Read(snap, loop.DBDir), ScheduledOff: scheduledOff(snap),
		SkipFeed: num(snap["ingest"], "skipFeedLimit"), Failures: state.Failures, Unmade: state.Unmade,
		Stage: &feedrun.Stage{Dirs: loop.listDirs(), CountryDir: loop.ccDir(),
			Fetcher: &feedfetch.Fetcher{RsyncBin: loop.RsyncBin, ASNDB: filepath.Join(loop.GeoIPDir, "asn.mmdb")}}})
}

// changeDetection is stages 6 and 7: the work list, its change detection and the decision whether anything is due.
func (u *updater) changeDetection() error {
	zone, err := u.loop.zone()
	if err != nil {
		return err
	}
	_, manifestErr := u.store.Get(dnsbl.ManifestID, nil)
	u.zone = zone
	// The failed downloads of today only, as pfb_failures() greps the error log for today's date.
	if day := u.loop.clock().In(zone).Format(time.DateOnly); u.state.FailuresDay != day {
		u.state.FailuresDay, u.state.Failures, u.state.Unmade, u.written = day, nil, nil, nil
	}
	if u.off {
		// A switched-off package builds nothing, and the pending feeds wait for it to be on again. Its apply runs at once.
		u.sinks.Line(false, "Core Updater: pfBlockerNG is disabled: the apply runs with no IP resource\n")
		if u.supersede() {
			// The takedown runs without this record too; the settle and the end of the Update write it again.
			if err := u.saveState(); err != nil {
				u.sinks.Line(true, "Core Updater: the state could not be saved before the package is taken down: %s\n", oneLine(err))
			}
		}
		return nil
	}
	// issue #4986: a snapshot that pfB-DNS cannot load is built again, whatever is due
	return u.planLists(dnsblActive(u.snap) && (errors.Is(manifestErr, resources.ErrNotFound) || decider.CheckSnapshot(u.snapshotPath()) != nil))
}

// snapshotPath is the DNSBL snapshot that pfB-DNS serves.
func (u *updater) snapshotPath() string { return filepath.Join(u.stateDir, "dnsbl.snapshot") }

// supersede forgets the token applied last when the settings file is another one, and says whether it did (issue #5713): what
// this Update builds may reach the firewall whether or not it settles the file's token, so the earlier file has to wait again.
func (u *updater) supersede() bool {
	if u.state.AppliedToken == "" || u.state.AppliedToken == u.settings.FileToken() {
		return false
	}
	u.state.AppliedToken = ""
	return true
}

// missingCredential says what the credential set of a feed lacks: a value for each of fields, or the set itself.
func missingCredential(set string, fields []string) string {
	if len(fields) == 0 {
		return fmt.Sprintf("the feed is not run: the credential set %s does not exist", set)
	}
	return fmt.Sprintf("the feed is not run: the credential set %s has no usable value for %s", set, strings.Join(fields, ", "))
}

// scope is the Update's scope: a manual Update's, both for any other. A narrow scope runs none of the other side's
// stages, but a dnsbl one publishes and applies DNSBLIP's sets (issue #4564).
func (u *updater) scope() string {
	if u.req.Trigger != "manual" {
		return "both"
	}
	return cmp.Or(u.req.Scope, "both")
}

// pendingAfter writes the Updater's state with feeds as the feeds left to a later Update.
func (u *updater) pendingAfter(feeds []string) error {
	u.state.PendingFeeds = feeds
	return u.saveState()
}

// saveState writes the Updater's state. The failure counts are not the Updater's alone: a reset may have cleared them since
// it read them, so under the state's lock it adds the failures it counted and has not written to the counts it finds for
// its day (none when the file holds another day, or none after a reset); the work list keeps deciding from the counts read
// at the start.
func (u *updater) saveState() error {
	lock, err := lockState(u.stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	st := u.state
	st.Failures = map[string]int{}
	var held updaterState
	b, err := os.ReadFile(filepath.Join(u.stateDir, updaterStateName))
	switch {
	case err != nil || json.Unmarshal(b, &held) != nil:
		// missing or unreadable is no reset (a reset never removes the file): the counts this Update last wrote stand, or
		// those read at its start before it wrote any
		base := u.written
		if base == nil {
			base = u.state.Failures
		}
		maps.Copy(st.Failures, base)
	case held.FailuresDay == u.state.FailuresDay:
		maps.Copy(st.Failures, held.Failures)
	default: // a reset, or the first save of a new day
		u.state.Unmade, st.Unmade = nil, nil
	}
	for name, n := range u.added {
		st.Failures[name] += n
	}
	out, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := writeList(filepath.Join(u.stateDir, updaterStateName), string(out)); err != nil {
		return err
	}
	u.added, u.written = nil, st.Failures
	return nil
}

// countFailure counts one failed download of the feed name today, written at once so that an Updater that dies keeps it.
func (u *updater) countFailure(name string) error {
	if u.added == nil {
		u.added = map[string]int{}
	}
	u.added[name]++
	return u.saveState()
}

// refusedAccess names the credential set to check when the server answered a feed that uses one, set, with 401 or 403.
func refusedAccess(set, reason string) string {
	if set == "" || !strings.HasPrefix(reason, "401 ") && !strings.HasPrefix(reason, "403 ") {
		return ""
	}
	return "; the server refused access: check the credential set " + set
}

// dnsblStage is stage 8's per-feed part, before which the lists a reboot took are put back; the group-level part runs with the
// publication (stage 10).
func (u *updater) dnsblStage() error {
	if !u.building {
		return nil
	}
	u.restoreLists()
	if u.scope() == "ip" {
		return nil
	}
	return u.runLists("dnsbl")
}

// foldDNSBL tells the store that nothing serves its dnsbl/* bodies, before each dnsbl/* publication and at settle (#4036 plan
// section 3.5): Core's pfB-DNS serves the snapshot file (#4303), so every removed dnsbl/* body is deleted.
func (u *updater) foldDNSBL() error {
	return u.store.FoldApplied("dnsbl/", map[string]resources.Cursor{})
}

// publishDNSBLStage is stages 9 and 10: DNSBLIP and the dnsbl/* publication, through the DNSBL build. An ip Update builds
// none of it: the IP sets take DNSBLIP's lists as the last DNSBL build wrote them.
func (u *updater) publishDNSBLStage() error {
	if !u.building {
		return nil
	}
	if u.scope() == "ip" {
		u.dnsblOut.DNSBLIP = standingDNSBLIP(u.snap, u.loop.DBDir)
		return nil
	}
	if err := u.foldDNSBL(); err != nil {
		return err
	}
	u.top1mWhitelist()
	out, err := DNSBLSet{Store: u.store, FeedDir: u.db("dnsbl"), ListDir: u.loop.DBDir, Top1m: u.db("pfbalexawhitelist.txt"),
		PSL: filepath.Join(u.loop.ShareDir, "dnsbl_psl"), SafeSearchDir: u.loop.ShareDir, Snapshot: u.snapshotPath(),
		Log: u.lineWriter(), ops: u.loop.ops}.Build(context.Background(),
		DNSBLInput{Settings: u.snap, Changed: u.changed})
	u.dnsblOut = out
	u.issues = append(u.issues, out.Issues...)
	if err == nil {
		u.did("dnsbl", u.buildFailures(out.Issues)...)
		u.keepLists(keptDNSBL)
		if u.migrates != "" && dnsblActive(u.snap) && !slices.ContainsFunc(out.Issues, func(i apply.Issue) bool { return i.Code == "dnsbl_snapshot_failed" }) {
			u.sinks.Line(false, "Core Updater: the DNSBL bypass list becomes the Group Policy %q: SafeSearch and No AAAA no longer apply to its clients either\n", u.migrates)
		}
	}
	return err
}

// geoSets is stage 11.
func (u *updater) geoSets() error {
	if !u.building || u.scope() == "dnsbl" {
		return nil
	}
	sets, err := GeoSets{CCDir: u.ccDir(), OrigDir: u.db("original"), Folders: u.folders(), Enabled: true,
		Force: u.req.Trigger == "manual" && u.req.Force == "parse", GeoIPChanged: u.geoMarker || u.extrasOut.GeoIPChanged,
		Log: u.lineWriter(), ops: u.loop.ops}.Build(context.Background(), u.snap["feeds/geoip"])
	u.geoSetsOut = sets
	u.did("geoip")
	switch {
	case errors.Is(err, ErrNoCountryData):
		u.sinks.Line(false, "Core Updater: no GeoIP country data: no continent set is built\n")
		u.did("geoip", Failure{Resource: "geoip", Stage: "parse", Code: "country_data_missing", Message: "no continent set is built: " + err.Error()})
		u.geoFailed = true
	case err != nil:
		u.sinks.Line(true, "Core Updater: %s\n", oneLine(err))
		issue := apply.Issue{Resource: "geoip", Stage: "parse", Code: "continent_set_failed", Message: oneLine(err)}
		u.issues = append(u.issues, issue)
		u.did("geoip", u.buildFailures([]apply.Issue{issue})...)
		u.geoFailed = true
	}
	return nil
}

func oneLine(err error) string { return strings.ReplaceAll(err.Error(), "\n", "; ") }

func (u *updater) folders() map[string]string {
	return map[string]string{"deny": u.db("deny"), "permit": u.db("permit"), "match": u.db("match"), "native": u.db("native")}
}

// ipStage is stage 12's per-feed part.
func (u *updater) ipStage() error {
	if !u.building || u.scope() == "dnsbl" {
		return nil
	}
	return u.runLists("ipv4", "ipv6")
}

// emptiedByProvider names the sets of ids, whose country lists have no network, while IPinfo or IP2Location makes them: they know no represented
// country, no proxy and no satellite provider, and IP2Location not Kosovo, so what selects those alone blocks nothing (issue #291).
func (u *updater) emptiedByProvider(ids []string) {
	provider := madeOf(u.ccDir())
	why := "is empty: the data of " + geoip.Provider(provider) + " has no network for the countries it selects"
	var empty []Failure
	if geoip.Lite(provider) {
		for _, id := range ids {
			u.sinks.Line(true, "\n[ %s ] "+why+"\n", setGroup(id))
			empty = append(empty, Failure{Resource: id, Stage: "parse", Code: "country_set_empty", Params: map[string]any{"provider": provider}, Group: setGroup(id), Message: "the set " + why})
		}
	}
	u.did("country-sets", empty...)
}

// publishIP is stages 13 to 16: the IP sets (recompute, the Exempt groups, the canonical sets and the Uber unions run inside
// IPSets.Build), the closing report, and the geo-catalog. A dnsbl Update builds and publishes DNSBLIP's sets alone, from
// the lists its DNSBL build just wrote (issue #4564).
func (u *updater) publishIP() error {
	if !u.building {
		return nil
	}
	only := u.scope() == "dnsbl"
	sets := IPSets{FeedDirs: map[string]string{"ipv4": u.db("original"), "ipv6": u.db("original")}, Folders: u.folders(),
		StateDir: u.stateDir, Store: u.store}
	before := len(u.issues)
	missing := false
	geo, db, err := CountryLookup(filepath.Join(u.ccDir(), geoip.Lookup))
	switch {
	case err == nil:
		defer db.Close()
		sets.Geo, sets.GeoRelease = geo, db.Metadata.BuildEpoch
	case errors.Is(err, fs.ErrNotExist):
		missing = true
	default:
		u.issues = append(u.issues, apply.Issue{Resource: "geoip", Stage: "dedup", Code: "country_lookup_failed",
			Message: "the country database cannot be opened: until it can, an Update makes no whole /24 for dMax, nor for Max while countries are excluded"})
	}
	holes, err := IPHoles(u.store)
	if err != nil { // as an unreadable manifest's DNSBL unlocks: built without them
		u.issues = append(u.issues, apply.Issue{Resource: IPHolesID, Stage: "dedup", Code: "ip_unlocks_unreadable",
			Message: "the temporary IP unlocks cannot all be read, so each one that cannot is blocked again: " + err.Error()})
	}
	u.did("ip-lookups", u.buildFailures(u.issues[before:])...)
	// why not the store: "A table that did not load" in docs/misc/architecture-notes.md
	refused := map[string]bool{}
	for _, f := range u.state.Open {
		refused[f.Item] = true // a table is there under its alias, any other failure under its resource
	}
	if missing && reputationSettings(u.snap["policy/ip"]).NeedsCountry() {
		issue := apply.Issue{Resource: "geoip", Stage: "dedup", Code: "country_database_missing",
			Message: "there is no country database: until there is one, an Update makes no whole /24 for dMax, nor for Max while countries are excluded"}
		u.issues = append(u.issues, issue)
		u.did(countryWork, u.buildFailures([]apply.Issue{issue})...)
	}
	out, err := sets.Build(context.Background(), IPInput{Settings: u.snap, Changed: u.changed, GeoSets: u.geoSetsOut,
		DNSBLIP: u.dnsblOut.DNSBLIP, DNSBLIPOnly: only, Holes: LiveIPHoles(holes, u.loop.clock()), Refused: refused})
	u.ipOut = out
	u.issues = append(u.issues, out.Issues...)
	if err == nil {
		u.didIPSets(out.Issues, only)
	}
	// with a database there, the failure ends once the IP lists were built with it
	if !missing && (sets.Geo == nil || err == nil && out.Countries) {
		u.did(countryWork)
	}
	if err == nil && !only {
		u.emptiedByProvider(out.NoCountry)
		u.keepLists(keptIP)
		u.closing(out.Closing)
	}
	u.lastUpdated()
	if err != nil || only {
		return err
	}
	members, err := GeoCatalog(u.ccDir(), u.loop.ASNTable)
	switch {
	case errors.Is(err, fs.ErrNotExist): // no conversion has published one yet
	case err != nil:
		return err
	default:
		g, err := u.store.Publish("geo-catalog", members, nil)
		if err != nil {
			return err
		}
		u.catalog = &apply.Resource{ID: "geo-catalog", Generation: g}
	}
	return nil
}

// countryWork is the use of the country database by Max and dMax.
const countryWork = "country-database"

// closing is the closing report (a port of the former pfblockerng.sh closingprocess, the dedup sanity part): the counts and the verdict of the
// closing pass, when it ran. Without De-Duplication there is no masterfile to check, so no final count and no verdict (#5129).
func (u *updater) closing(s *ipset.Sanity) {
	if s == nil {
		return
	}
	u.sinks.Line(false, "\n===[ FINAL Processing ]=====================================\n")
	u.sinks.Line(false, "   [ Original IP count   ]  [ %d ]\n", s.Original)
	if s.Checked {
		u.sinks.Line(false, "   [ Final IP Count  ]  [ %d ]\n", s.Final)
	}
	switch {
	case !s.Checked:
	case s.Passed:
		u.sinks.Line(false, "Database Sanity check [  PASSED  ]\n")
	default:
		u.sinks.Line(false, "Database Sanity check [  FAILED  ] ** These two counts should match! **\nMasterfile Count    [ %d ]\nDeny folder Count   [ %d ]\n",
			s.MasterCat, s.Deny)
	}
	for _, l := range []struct {
		head string
		rows []string
	}{{"Masterfile/Deny folder uniq check", s.DupMaster}, {"Deny folder/Masterfile uniq check", s.DupDeny}, {"Empty Lists", s.Empty}} {
		if len(l.rows) > 0 {
			u.sinks.Line(false, "%s\n%s\n", l.head, strings.Join(l.rows, "\n"))
		}
	}
}

// applyPrefixes are the id prefixes of what the apply is requested to load within the scope: of a dnsbl Update, DNSBLIP's
// sets alone (issue #4564).
func (u *updater) applyPrefixes() []string {
	switch {
	case u.off: // the apply takes the package's aliases down
		return nil
	case u.scope() == "dnsbl":
		return []string{apply.DNSBLIPPrefix}
	}
	return []string{"geo-catalog", "ip-aggregate/", "ip-set/"}
}

// request is the apply's version 2 request: every ip-set, ip-aggregate and the geo-catalog the store holds, and every
// removal, within the scope (applyPrefixes). Taken from the store, it also hands
// the apply what an earlier Update published and no apply took. While the package is off it lists none of them: the
// apply takes the package's aliases down. The token is the Updater's own snapshot's, and only an Update of both scopes
// has one (issue #4621), but not a Reload that may not build all of the change (issue #5831).
func (u *updater) request() (apply.Request, error) {
	r := apply.Request{Trigger: u.req.Trigger, Scope: u.scope(), Issues: u.issues,
		PendingToken: u.token, Settings: u.applySettings, Reload: u.state.ReloadOwed}
	if u.req.Lifecycle != "" { // issue #4599: the apply drops the install record this Update carried; a pkgOp alone is the hooks'
		r.Lifecycle, r.PkgOp = u.req.Lifecycle, u.req.PkgOp
	}
	for _, prefix := range u.applyPrefixes() {
		ids, err := u.store.IDs(prefix)
		if err != nil {
			return r, err
		}
		for _, id := range ids {
			reply, err := u.store.Current(id) // the index alone: the apply reads and checks the bodies itself
			if err != nil {
				return r, err
			}
			var meta struct {
				Action    string   `json:"action"`
				Direction []string `json:"direction"`
			}
			if err := json.Unmarshal(reply.Metadata, &meta); err != nil {
				return r, err
			}
			res := apply.Resource{ID: id, Generation: reply.Generation}
			if id != "geo-catalog" {
				res.Action, res.Direction, res.Entries = meta.Action, meta.Direction, reply.Entries
			}
			r.Resources = append(r.Resources, res)
		}
		removed, err := u.store.RemovedIDs(prefix)
		if err != nil {
			return r, err
		}
		r.Removed = append(r.Removed, removed...)
	}
	if r.Scope != "ip" {
		r.DNSBL = u.dnsblOut.DNSBL
	}
	return r, nil
}

// applyStage is stage 18: the one invocation of the Outpost apply, through the holder that keeps the Update lock while the
// apply runs (process.RunIndependent: never signalled). Its stdin is the request, its fd 3 a result file of its own,
// update.log.apply, read with the version 2 rules. Its state is saved first: the plan's pending feeds.
func (u *updater) applyStage() error {
	if u.scope() != "ip" {
		if err := u.recordDNS(); err != nil { // before the apply, which has Core configure pfB-DNS again
			return fmt.Errorf("the DNS settings of the Update cannot be recorded: %w", err)
		}
	}
	if !u.building && !u.off {
		// Nothing is due, but the store may hold what an earlier Update published and no apply that
		// ran to its end was requested to load: it is applied now.
		waiting, err := u.unrequested()
		if err != nil || !waiting {
			return err
		}
		u.sinks.Line(false, "Core Updater: the store holds generations no apply took: the apply runs\n")
	}
	req, err := u.request()
	if err != nil {
		return err
	}
	body, err := apply.Encode(req)
	if err != nil {
		return fmt.Errorf("the apply request cannot be written: %w", err)
	}
	in, remove, err := scratch(u.stateDir, ".stdin-*")
	if err != nil {
		return err
	}
	defer remove()
	if _, err := in.Write(body); err != nil {
		return err
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	result, err := replaceRegular(u.logPath + apply.ResultSuffix)
	if err != nil {
		return err
	}
	defer result.Close()
	var st workerState
	if err := runNative(u.program, u.lock, result, in, u.log, &st); err != nil {
		return err
	}
	status := -1
	switch {
	case st.Failure != "":
		return fmt.Errorf("the apply did not run: %s", st.Failure)
	case st.Signal != 0:
		u.applyErr = fmt.Errorf("the apply ended by signal %s", syscall.Signal(st.Signal))
	case st.ExitCode != nil:
		status = *st.ExitCode
	}
	exit := apply.ExitOf(status)
	switch exit {
	case apply.Deferred:
		u.sinks.Line(false, "Core Updater: the apply deferred the Update (exit status 75)\n")
		return ErrDeferred
	case apply.Refused:
		return errors.New("the apply refused the request (exit status 2)")
	case apply.Failed:
		if u.applyErr == nil {
			u.applyErr = fmt.Errorf("the apply failed: exit status %d", status)
		}
	}
	if exit == apply.Succeeded {
		u.requested = &req // recorded once the settle reconciled the result
	}
	res, err := apply.ReadResult(result, req)
	unreadable := err != nil && !errors.Is(err, apply.ErrCut)
	// a failed apply whose result is not whole may have needed a firewall reload it did not launch (ErrCut's lower bounds)
	blind := exit == apply.Failed && (err != nil || emptyFile(result))
	// saved below, at the settle, or as the Update ends
	kept := u.state.Open
	if !blind && err == nil { // a result that is not whole does not show that an earlier failure is gone
		kept = slices.DeleteFunc(kept, u.covers)
	}
	u.state.Open = openFailures(kept, u.issues, res.Failed)
	u.didApply(!blind && err == nil, res.Failed)
	// issue #4598: an apply that failed, or whose result cannot be read, is owed until one succeeds, with the firewall reload
	// it reported, or may have left, not launched; recorded at once, in one write, whatever follows
	if exit == apply.Failed || unreadable || res.ReloadOwed {
		u.state.ApplyOwed, u.state.ReloadOwed = true, u.state.ReloadOwed || res.ReloadOwed || blind
		if serr := u.saveState(); serr != nil {
			return errors.Join(u.applyErr, fmt.Errorf("the Updater's state cannot record the apply owed: %w", serr))
		}
	}
	if unreadable {
		return errors.Join(u.applyErr, fmt.Errorf("the apply's result cannot be read: %w", err))
	}
	if err != nil {
		u.sinks.Line(true, "Core Updater: %v\n", err)
		res.IPChanged, res.DNSBLChanged = true, true // lower bounds: assume a change
	}
	u.applied = &res
	return nil
}

// emptyFile is whether f holds nothing, or cannot be told to hold something.
func emptyFile(f *os.File) bool {
	fi, err := f.Stat()
	return err != nil || fi.Size() == 0
}

// owe pays the debts applyStage recorded (issue #4598): an owed apply is paid by one of both scopes that succeeded, or by that of the
// Update that alone owed it, an owed firewall
// reload by any apply that launched one. It reports whether the state changed.
func (u *updater) owe(res apply.Result) bool {
	paid := u.state.ApplyOwed && u.requested != nil && (u.requested.Scope == "both" || u.shared.owes)
	reloaded := u.state.ReloadOwed && res.ReloadLaunched
	if paid {
		u.state.ApplyOwed = false
		if !u.off { // an apply that took all down tells no hook
			u.state.PendingFeeds = nil
		}
	}
	if reloaded {
		u.state.ReloadOwed = false
	}
	return paid || reloaded
}

// unrequested reports whether the store holds a generation within the scope (applyPrefixes), or a
// removal, that no apply that ran to its end was requested to load. An owed apply is not its to start (issue #4598): the
// scheduler retries it with an apply Update, which builds the DNSBL data this one leaves out.
func (u *updater) unrequested() (bool, error) {
	for _, prefix := range u.applyPrefixes() {
		ids, err := u.store.IDs(prefix)
		if err != nil {
			return false, err
		}
		for _, id := range ids {
			// the index alone: a damaged body is the next publication's to repair, not a reason to fail the tick
			current, err := u.store.Generation(id)
			if err != nil {
				return false, err
			}
			if g, ok := u.state.Requested[id]; !ok || g != current {
				return true, nil
			}
		}
		removed, err := u.store.RemovedIDs(prefix)
		if err != nil {
			return false, err
		}
		for _, id := range removed {
			if !slices.Contains(u.state.RequestedRemoved, id) {
				return true, nil
			}
		}
	}
	return false, nil
}

// postHook is stage 19: after the apply returned, under the Update lock, before the Update is reported finished; only
// after an apply that succeeded.
func (u *updater) postHook() error {
	if u.applied == nil || u.applyErr != nil || !u.building {
		return nil
	}
	var groups []string
	if u.dnsblOut.DNSBL != nil {
		for _, g := range u.dnsblOut.DNSBL.Groups {
			if g.Changed {
				groups = append(groups, "DNSBL_"+g.Name) // the hooks' spelling: the group's alias, as the PHP pass passed it
			}
		}
	}
	bit := map[bool]string{true: "1", false: "0"}
	u.hooks(context.Background(), "post", map[string]string{"IP_CHANGED": bit[u.applied.IPChanged], "DNSBL_CHANGED": bit[u.applied.DNSBLChanged || u.dnsblOut.Changed],
		"STATUS": "ok", "CHANGED_IP_ALIASES": strings.Join(u.applied.ChangedAliases, " "), "CHANGED_DNSBL_GROUPS": strings.Join(groups, " ")})
	return nil
}

// settle is stage 20: what the apply applied becomes the store's baseline and what it removed is deleted (a failed id
// keeps its cursor), pfB-DNS's report is folded, and every file the index does not keep is swept: what a stopped
// removal or a stopped Applied left (#4181). An apply that took the package down leaves no IP set a baseline. One that
// failed fails the Update here, once what it applied is settled.
func (u *updater) settle() error {
	var errs []error
	if u.applied != nil {
		for _, id := range slices.Sorted(maps.Keys(u.applied.Applied)) {
			errs = append(errs, u.store.Applied(id, u.applied.Applied[id]))
		}
		for _, id := range u.applied.Removed {
			errs = append(errs, u.store.RemovalApplied(id))
		}
	}
	if u.store != nil {
		errs = append(errs, u.foldDNSBL()) // a writer: it repairs a damaged index
		if u.off && u.requested != nil {   // the apply took every set down: the firewall has no generation of any
			ids, err := u.store.AppliedIDs("ip-")
			errs = append(errs, err)
			for _, id := range ids {
				errs = append(errs, u.store.Applied(id, 0))
			}
		}
		errs = append(errs, u.store.Sweep())
	}
	// what the store could not record stays owed, with the pending feeds
	if u.applied != nil && errors.Join(errs...) == nil && u.owe(*u.applied) {
		errs = append(errs, u.saveState())
	}
	if err := errors.Join(append(errs, u.applyErr)...); err != nil {
		return err
	}
	// Settled: what the apply was requested to load is not requested again (an id it refused is its own issue to raise),
	// the plan's pending feeds stand, and the markers whose consumers all succeeded are consumed.
	if r := u.requested; r != nil {
		requested, removed := map[string]uint64{}, slices.Clone(r.Removed)
		if r.Scope == "dnsbl" { // DNSBLIP's sets alone were requested: what the other applies were requested stands
			for id, g := range u.state.Requested {
				if !strings.HasPrefix(id, apply.DNSBLIPPrefix) {
					requested[id] = g
				}
			}
			for _, id := range u.state.RequestedRemoved {
				if !strings.HasPrefix(id, apply.DNSBLIPPrefix) {
					removed = append(removed, id)
				}
			}
		}
		for _, res := range r.Resources {
			requested[res.ID] = res.Generation
		}
		u.state.Requested, u.state.RequestedRemoved = requested, removed
		if u.fileToken != "" { // a walk of every feed applied the change the file marked (issue #5713)
			u.state.AppliedToken = u.fileToken
		}
	}
	if err := u.saveState(); err != nil {
		return err
	}
	if !u.building {
		return nil
	}
	if u.scope() != "dnsbl" && !u.geoFailed {
		return u.extras.ClearGeoIPUpdate()
	}
	return nil
}
