package update

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// DNSBLSet is the group-level DNSBL work of an Update (spec section 3, stages 8 to 10; issue #4038, sub-slice 9g): the
// dnsbl/* publication through slice 7a's assembler with the feeds the per-feed stage parsed, the settings' whitelist, TLD
// and logging inputs, TOP1M, SafeSearch and the PSL; the removed-list cleanup of the DNSBL feed folder; DNSBLIP's lists.
// Every path is the caller's.
type DNSBLSet struct {
	Store         *resources.Store
	FeedDir       string // the DNSBL feed folder: the per-feed stage's Paths.FeedDir for dnsbl feeds ($pfb['dnsdir'])
	ListDir       string // where DNSBLIP_v4.txt and DNSBLIP_v6.txt are written ($pfb['dbdir'])
	Top1m         string // the TOP1M whitelist the Update writes before the build (pfbalexawhitelist.txt)
	PSL           string // the PSL authority the package ships
	SafeSearchDir string // the folder of the package's SafeSearch lists, pfb_dnsbl.<name>.conf
	// Snapshot is the file the build writes pfB-DNS's decider snapshot to, built from the set it published (issue #4303); ""
	// writes none.
	Snapshot string
	Log      io.Writer // the Update log's lines: a feed's regex cost warning; nil discards
}

// DNSBLInput is what one Update hands the DNSBL build.
type DNSBLInput struct {
	// Settings are the snapshot's projections: feeds/dnsbl, policy/dnsbl, dns, schedule (the Blacklist categories), and for the Group
	// Policies policy/clients and extras.
	Settings map[string]map[string]any
	Changed  map[string]bool // the DNSBL feeds the per-feed stage parsed this Update, by dnsblSource.stem
}

// DNSBLOut is what the DNSBL build gives the rest of the Update.
type DNSBLOut struct {
	// DNSBL is the apply request's dnsbl: the manifest's generation and the groups; nil while DNSBL is not active. A group's
	// Changed (a feed of it was parsed this Update) only drives statistics and is not recovered after a failure.
	DNSBL *apply.DNSBL
	// DNSBLIP is IPInput.DNSBLIP for the IP sets (sub-slice 9h): never nil, empty while DNSBLIP is off or DNSBL is not
	// active, so that the IP sets' prune removes its lists from the class folders. A set's Changed is whether this Update
	// rewrote its list: after a failed write it is not recovered (the next Update finds the list as written), so a consumer
	// detects a content change itself, as the IP sets do by their inputs' digests.
	DNSBLIP []GeoSet
	Issues  []apply.Issue
	// Changed is whether this build gave dnsbl/manifest a new generation: a feed, a setting, or a temporary unlock that
	// expired (issues #517, #1508). The post hook's PFB_DNSBL_CHANGED takes it with the apply's report.
	Changed bool
}

// dnsblSource is a feed in a group, without its rows.
type dnsblSource struct {
	dnsbl.Feed
	// stem names its files in FeedDir: its name, or with shared feeds (issue #6119) that of the feedset.List, which each of its groups reads
	stem string
}

// dnsblRemove removes, and dnsblLstat inspects, a file of the removed-list cleanup: a test's fault seams.
var dnsblRemove, dnsblLstat = os.Remove, os.Lstat

// dnsblipList is a DNSBLIP list Build writes once every step that can fail has passed.
type dnsblipList struct {
	set  GeoSet
	body []byte
}

// Build runs the DNSBL build of one Update. DNSBL is active only while policy/dnsbl.enabled and dns.pfbDnsEnabled are on, as
// pfb_dnsbl_active() decides (pfBlockerNG's own switch holds whenever an Update runs); while it is not, the build publishes
// nothing, removes every dnsbl/* resource and DNSBLIP's lists. Every read and check runs before the first change, so a
// cancelled Update, settings that are absent or of the wrong type, or a read error change nothing. The publication writes
// the bodies before the manifest: if it fails, the store may hold new bodies, but the manifest, and so the data a client
// assembles, is the one before. A failure after the publication (the feed folder's cleanup, a DNSBLIP list's write) is
// returned too, and the next Update finishes it: both compare what is there.
func (s DNSBLSet) Build(ctx context.Context, in DNSBLInput) (DNSBLOut, error) {
	out := DNSBLOut{DNSBLIP: []GeoSet{}}
	if err := checkDNSBLSettings(in.Settings); err != nil {
		return out, err
	}
	policy := in.Settings["policy/dnsbl"]
	enabled := dnsblActive(in.Settings)
	configured := dnsblFeeds(in.Settings)
	feeds, taken := distinctFeeds(configured)
	var lists []dnsblipList
	if enabled {
		var err error
		if lists, err = s.dnsblipLists(feeds, dnsblipSets(in.Settings)); err != nil {
			return out, err
		}
	}

	var set dnsbl.Set
	var ssRefused []string
	invalid, refused := map[string]int{}, map[string]bool{}
	if enabled {
		set = dnsbl.Set{BuiltinLogFlag: mechanismFlag(settingText(policy, "logging")), Top1mEnabled: settingBool(policy, "top1m"),
			Whitelist: settingItems(policy["whitelist"], "domain"), TLDWildcard: settingBool(in.Settings["dns"], "tldWildcard"),
			TLDBlacklist: settingItems(policy["tldBlacklist"], "tld"), TLDExclusions: settingItems(policy["tldExclusions"], "domain")}
		if set.Top1mEnabled {
			b, err := os.ReadFile(s.Top1m)
			switch {
			case err == nil:
				set.Top1m = slices.DeleteFunc(strings.Split(string(b), "\n"), func(l string) bool { return l == "" })
			case !errors.Is(err, fs.ErrNotExist): // a missing list fails the publication, as today's writer does
				return out, err
			}
		}
		var err error
		if set.PSL, err = os.ReadFile(s.PSL); err != nil {
			return out, err
		}
		set.SafeSearch, ssRefused = s.safeSearch(settingBool(policy, "safeSearch"), settingBool(policy, "safeSearchDoh"), policy)
		read := map[string]bool{}
		for _, f := range feeds {
			if !feedstage.ValidName(f.Name) || !feedset.ValidStem(f.stem) {
				refused[f.Name] = true // never joined into a path
				continue
			}
			if read[f.stem] { // one body, whose rows its first use gave
				set.Feeds = append(set.Feeds, f.Feed)
				continue
			}
			file, err := os.Open(filepath.Join(s.FeedDir, f.stem+".parsed.ndjson"))
			if errors.Is(err, fs.ErrNotExist) {
				continue // not parsed yet, or parsed to nothing on its first run: today's writer skips it too
			}
			if err != nil {
				return out, err
			}
			var bad int
			f.Rows, bad, err = dnsbl.ReadStaged(file)
			file.Close()
			if err != nil {
				return out, fmt.Errorf("%s: %w", f.Name, err)
			}
			invalid[f.Name] += bad
			read[f.stem] = true
			set.Feeds = append(set.Feeds, f.Feed)
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}

	if !enabled {
		held, err := s.Store.IDs("dnsbl/")
		for _, id := range held {
			err = errors.Join(err, s.Store.Remove(id))
		}
		if s.Snapshot != "" {
			for _, path := range []string{s.Snapshot, s.Snapshot + ".tmp"} {
				if rerr := os.Remove(path); !errors.Is(rerr, fs.ErrNotExist) {
					err = errors.Join(err, rerr)
				}
			}
		}
		if err != nil {
			return out, err
		}
	} else {
		prev, err := s.Store.Current(dnsbl.ManifestID)
		if err != nil && !errors.Is(err, resources.ErrNotFound) {
			return out, err
		}
		// issue #1508: an Update keeps each temporary unlock until its expiry, unless the whitelist it publishes covers it. Unlocks
		// that cannot be read are not kept, as pfB-DNS serves none it cannot read, and the build goes on.
		held, err := dnsbl.Unlocks(s.Store)
		var unreadable []apply.Issue
		if err != nil {
			unreadable = []apply.Issue{{Resource: dnsbl.ManifestID, Stage: "apply", Code: "dnsbl_unlocks_unreadable",
				Message: "the temporary unlocks cannot be read, none is kept: " + oneLine(err)}}
		}
		live := dnsbl.LiveUnlocks(held, time.Now())
		var locks []string
		for _, u := range live {
			if u.Lock {
				locks = append(locks, u.Domain)
			}
		}
		covered, locked := decider.WhitelistCovers(set.Whitelist), decider.LockCovers(locks) // an unlock below a lock stays needed
		// a Group Policy may deny what Baseline's whitelist allows
		policies := slices.ContainsFunc(rows(in.Settings["policy/clients"]["policies"]), func(p map[string]any) bool { return settingBool(p, "enabled") })
		set.Unlock = slices.DeleteFunc(live, func(u dnsbl.Unlock) bool { return !u.Lock && !policies && covered(u.Domain) && !locked(u.Domain) })
		res, err := publishDNSBL(s.Store, set)
		if err != nil {
			return out, err
		}
		out.Changed = res.Generation != prev.Generation
		if out.DNSBL, err = s.groups(res.Generation, feeds, in.Changed); err != nil {
			return out, err
		}
		for _, name := range res.Refused {
			refused[name] = true
		}
		out.Issues = slices.Concat(publishIssues(feeds, refused, invalid, res.Dropped, ssRefused), taken, unreadable)
		// A deny feed whose staged list is over a per-feed regex cap (staged before the caps, or while the feed permitted)
		// serves none of its regex rules: the build leaves them out. Every query walks every regex rule served: a feed of
		// very many is served whole. The admin is told of both once the snapshot that serves the build is written.
		refusedRegex, heavy := decider.RegexFeedReport(res.Set, settingBool(in.Settings["dns"], "regexCap"))
		if s.Snapshot != "" {
			// Core serves the snapshot (#4303): a failed build is reported and keeps the file it had, which Core keeps serving.
			base, policies, issues := s.policyLayers(in.Settings, res.Set)
			out.Issues = append(out.Issues, issues...)
			if regexes, err := decider.WriteSnapshot(s.Snapshot, base, in.Settings["dns"], policy, policies); err == nil {
				out.DNSBL.Regexes = &regexes
			} else {
				out.Issues = append(out.Issues, apply.Issue{Resource: "dnsbl/snapshot", Stage: "apply", Code: "dnsbl_snapshot_failed",
					Message: "the DNSBL snapshot is not written, the previous one stays: " + oneLine(err)})
				refusedRegex, heavy = nil, nil // the previous snapshot is served, not this build
			}
		}
		for _, over := range refusedRegex {
			message := regexCapMessage(over)
			fmt.Fprintf(cmp.Or(s.Log, io.Discard), "\n[ DNSBL ] %s: %s\n", over.Feed, message)
			out.Issues = append(out.Issues, apply.Issue{Resource: "feed/dnsbl:" + over.Feed, Stage: "apply",
				Code: "regex_cap_exceeded", Message: message})
		}
		for _, load := range heavy {
			message := fmt.Sprintf("%d regex rules of %d instructions are served; over %d rules or %d instructions, every DNS "+
				"lookup that reaches them slows: all are still served", load.Rules, load.Insts, regexrules.REGEX_FEED_WARN_RULES,
				regexrules.REGEX_FEED_WARN_INSTS)
			fmt.Fprintf(cmp.Or(s.Log, io.Discard), "\n[ DNSBL ] %s: %s\n", load.Feed, message)
			out.Issues = append(out.Issues, apply.Issue{Resource: "feed/dnsbl:" + load.Feed, Stage: "parse", Code: "regex_feed_heavy",
				Message: message})
		}
	}

	removed, err := s.cleanup(configured)
	for _, name := range removed {
		out.Issues = append(out.Issues, apply.Issue{Resource: "feed/dnsbl:" + name, Stage: "parse", Code: "feed_files_removed",
			Message: "no configured feed names it, so its files are removed (a row the settings do not project counts as removed)"})
	}
	if err != nil {
		return out, err
	}
	out.DNSBLIP, err = s.writeDNSBLIP(lists)
	return out, err
}

// groups is the apply request's dnsbl: the manifest's generation and its groups, each changed when a feed of it was parsed
// this Update. The manifest names a group DNSBL_<name>; the request names it as the settings do.
func (s DNSBLSet) groups(generation uint64, feeds []dnsblSource, changed map[string]bool) (*apply.DNSBL, error) {
	reply, err := s.Store.Get(dnsbl.ManifestID, nil)
	if err != nil {
		return nil, err
	}
	var meta struct{ Groups []apply.Group }
	if err := json.Unmarshal(reply.Metadata, &meta); err != nil {
		return nil, err
	}
	for i, g := range meta.Groups {
		meta.Groups[i].Changed = slices.ContainsFunc(feeds, func(f dnsblSource) bool { return f.Group == g.Name && changed[f.stem] })
		meta.Groups[i].Name = strings.TrimPrefix(g.Name, "DNSBL_")
	}
	return &apply.DNSBL{Generation: generation, Groups: meta.Groups}, nil
}

// publishIssues are the publication's issues: a feed refused or with rows left out, in walk order; rows a fixed body left
// out; SafeSearch hosts of the wrong shape.
func publishIssues(feeds []dnsblSource, refused map[string]bool, invalid, dropped map[string]int, ssRefused []string) []apply.Issue {
	var issues []apply.Issue
	issue := func(resource, code, message string) {
		issues = append(issues, apply.Issue{Resource: resource, Stage: "parse", Code: code, Message: message})
	}
	reported := map[string]bool{}
	for _, f := range feeds {
		if reported[f.Name] {
			continue
		}
		reported[f.Name] = true
		if refused[f.Name] {
			issue("feed/dnsbl:"+f.Name, "feed_name_refused", "the feed's name cannot name a dnsbl resource: the feed is left out")
		} else if n := invalid[f.Name] + dropped[dnsbl.FeedPrefix+f.Name]; n > 0 {
			issue("feed/dnsbl:"+f.Name, "rows_left_out", fmt.Sprintf("%d rows are left out: the store cannot hold them", n))
		}
	}
	for _, id := range []string{dnsbl.Top1mID, dnsbl.SafeSearchID, dnsbl.PSLID} {
		if n := dropped[id]; n > 0 {
			issue(id, "rows_left_out", fmt.Sprintf("%d rows are left out: the store cannot hold them", n))
		}
	}
	for _, host := range ssRefused {
		issue(dnsbl.SafeSearchID, "safesearch_row_refused", fmt.Sprintf("a SafeSearch row of the wrong shape is left out: host %q", host))
	}
	return issues
}

// checkDNSBLSettings refuses settings a build cannot take for what they say: a projection it reads that is absent, or a
// field of the wrong type among those that decide whether DNSBL is active and which feeds are configured. Taking them would
// read a configured feed as removed and delete its files (today's $config_complete guard, pfblockerng_apply.inc).
func checkDNSBLSettings(settings map[string]map[string]any) error {
	type field struct{ name, kind string }
	check := func(where string, m map[string]any, fields ...field) error {
		for _, f := range fields {
			v := m[f.name]
			_, isBool := v.(bool)
			_, isText := v.(string)
			if f.kind == "bool" && !isBool || f.kind == "text" && !isText || f.kind == "list" && !objectList(v) {
				return fmt.Errorf("%s.%s is not a %s", where, f.name, f.kind)
			}
		}
		return nil
	}
	for _, p := range []struct {
		id     string
		fields []field
	}{
		{"feeds/dnsbl", []field{{"groups", "list"}}},
		{"policy/dnsbl", []field{{"enabled", "bool"}, {"groups", "list"}, {"whitelist", "list"}, {"tldBlacklist", "list"},
			{"tldExclusions", "list"}, {"top1m", "bool"}, {"safeSearchDohList", "list"}, {"dnsblIpAction", "text"}}},
		{"dns", []field{{"tldWildcard", "bool"}, {"pfbDnsEnabled", "bool"}}},
		{"schedule", []field{{"categoryUpdates", "bool"}, {"categoryProviders", "list"}}},
	} {
		m, ok := settings[p.id]
		if !ok {
			return fmt.Errorf("the DNSBL build needs the %s settings", p.id)
		}
		if err := check(p.id, m, p.fields...); err != nil {
			return err
		}
	}
	_, shared := settings["feeds/dnsbl"]["feeds"]
	for i, g := range rows(settings["feeds/dnsbl"]["groups"]) {
		where := fmt.Sprintf("feeds/dnsbl.groups[%d]", i)
		if shared {
			if err := check(where, g, field{"name", "text"}, field{"action", "text"}, field{"entries", "list"}); err != nil {
				return err
			}
			for j, e := range rows(g["entries"]) {
				if err := check(fmt.Sprintf("%s.entries[%d]", where, j), e, field{"kind", "text"}, field{"ref", "text"}, field{"enabled", "bool"}); err != nil {
					return err
				}
			}
			continue
		}
		if err := check(where, g, field{"name", "text"}, field{"action", "text"}, field{"customList", "text"}, field{"feeds", "list"}); err != nil {
			return err
		}
		for j, row := range rows(g["feeds"]) {
			if err := check(fmt.Sprintf("%s.feeds[%d]", where, j), row, field{"header", "text"}, field{"state", "text"}, field{"url", "text"}); err != nil {
				return err
			}
		}
	}
	provider := []field{{"title", "text"}, {"selected", "bool"}}
	if shared {
		if err := check("feeds/dnsbl", settings["feeds/dnsbl"], field{"feeds", "list"}); err != nil {
			return err
		}
		for i, f := range rows(settings["feeds/dnsbl"]["feeds"]) {
			if err := check(fmt.Sprintf("feeds/dnsbl.feeds[%d]", i), f, field{"id", "text"}, field{"name", "text"}); err != nil {
				return err
			}
		}
		provider = append(provider, field{"id", "text"})
	} else {
		provider = append(provider, field{"categories", "text"})
	}
	for i, p := range rows(settings["schedule"]["categoryProviders"]) {
		if err := check(fmt.Sprintf("schedule.categoryProviders[%d]", i), p, provider...); err != nil {
			return err
		}
	}
	return nil
}

// objectList: v is a list of objects.
func objectList(v any) bool {
	list, ok := v.([]any)
	return ok && !slices.ContainsFunc(list, func(item any) bool { _, ok := item.(map[string]any); return !ok })
}

// dnsblFeeds are the configured DNSBL feeds, without rows, in today's walk order ($lists, pfblockerng_apply.inc): each
// primary group put first, so the last primary group leads; then the selected Blacklist categories; then the other groups.
// A group's feeds are its rows that are not disabled and have a source, then its custom list; a group is DNSBL_<name>.
// A row without a source does not hide the group's other rows (issue #4656).
func dnsblFeeds(settings map[string]map[string]any) []dnsblSource {
	policy := settings["policy/dnsbl"]
	byName := map[string]map[string]any{}
	for _, g := range rows(policy["groups"]) {
		byName[settingText(g, "name")] = g
	}
	if _, shared := settings["feeds/dnsbl"]["feeds"]; shared {
		return sharedDNSBLFeeds(settings, byName)
	}
	var categories []dnsblSource
	if settingBool(settings["schedule"], "categoryUpdates") {
		flag := mechanismFlag(settingText(policy, "blacklistLogging"))
		for _, p := range rows(settings["schedule"]["categoryProviders"]) {
			title := settingText(p, "title")
			if !settingBool(p, "selected") || !feedstage.ValidName(title) {
				continue
			}
			for _, c := range strings.Split(settingText(p, "categories"), ",") {
				if c != "" {
					name := title + "_" + strings.ReplaceAll(c, "-", "_")
					categories = append(categories, dnsblSource{dnsbl.Feed{Name: name, Group: "DNSBL_" + title, LogFlag: flag}, name})
				}
			}
		}
	}
	lists := [][]dnsblSource{categories}
	for _, g := range rows(settings["feeds/dnsbl"]["groups"]) {
		if settingText(g, "action") != "unbound" {
			continue
		}
		name, gp := settingText(g, "name"), byName[settingText(g, "name")]
		f := dnsbl.Feed{Group: "DNSBL_" + name, LogFlag: mechanismFlag(settingText(gp, "logging")), Top1m: settingBool(gp, "top1mFilter")}
		var list []dnsblSource
		for _, row := range rows(g["feeds"]) {
			if settingText(row, "state") != "disabled" && settingText(row, "url") != "" {
				f.Name, f.Mode = settingText(row, "header"), settingText(row, "action")
				list = append(list, dnsblSource{f, f.Name})
			}
		}
		if settingText(g, "customList") != "" {
			f.Name, f.Mode, f.Provenance = name+"_custom", "deny", "user"
			list = append(list, dnsblSource{f, f.Name})
		}
		if settingBool(gp, "primary") {
			lists = slices.Insert(lists, 0, list)
		} else {
			lists = append(lists, list)
		}
	}
	return slices.Concat(lists...)
}

// sharedDNSBLFeeds are the dnsblFeeds of shared feeds (issue #6119), policy being the policy/dnsbl groups by name: each primary group put
// first, then the other groups, each with its entries in order and its Custom Sources after them.
func sharedDNSBLFeeds(settings map[string]map[string]any, policy map[string]map[string]any) []dnsblSource {
	var out []dnsblSource
	for _, g := range feedset.Read(settings, "").Groups {
		if g.Kind != "dnsbl" {
			continue
		}
		gp := policy[g.Name]
		var list, typed []dnsblSource
		for _, u := range g.Uses {
			f := dnsblSource{dnsbl.Feed{Name: u.Name, Group: "DNSBL_" + g.Name, LogFlag: mechanismFlag(settingText(gp, "logging")), Mode: "deny",
				Top1m: settingBool(gp, "top1mFilter")}, u.List.Stem}
			if u.Permit {
				f.Mode = "permit"
			}
			if u.List.Origin == feedset.Typed {
				f.Provenance = "user"
				typed = append(typed, f)
			} else {
				list = append(list, f)
			}
		}
		list = append(list, typed...)
		if settingBool(gp, "primary") {
			out = slices.Concat(list, out)
		} else {
			out = append(out, list...)
		}
	}
	return out
}

// distinctFeeds is feeds without those whose name an earlier one of other files has, as a feed can have the name of a category: they would
// share one body. Each has an issue.
func distinctFeeds(feeds []dnsblSource) ([]dnsblSource, []apply.Issue) {
	var kept []dnsblSource
	var issues []apply.Issue
	stems := map[string]string{}
	for _, f := range feeds {
		if first, ok := stems[f.Name]; ok && first != f.stem {
			resource := "feed/dnsbl:" + f.Name
			if !slices.ContainsFunc(issues, func(i apply.Issue) bool { return i.Resource == resource }) {
				issues = append(issues, apply.Issue{Resource: resource, Stage: "apply", Code: "list_name_taken",
					Message: "a feed and a DNSBL Category have this name: only the first of them is used"})
			}
			continue
		}
		stems[f.Name] = f.stem
		kept = append(kept, f)
	}
	return kept, issues
}

// cleanup is today's removed-list cleanup of the DNSBL feed folder: every file of a feed whose parsed rows are there and
// that is no configured feed now is removed, the parsed rows last, so a failed removal leaves the feed for the next Update
// to find; the names of the feeds removed whole are returned. Its resource left the store with the publication.
// Departure: a stored row the settings do not project (a header repeated in an earlier group, a hidden group) is still
// configured today and keeps its files; Core cannot see it, so it counts as removed, and the caller raises an issue for it.
func (s DNSBLSet) cleanup(feeds []dnsblSource) ([]string, error) {
	parsed, err := filepath.Glob(filepath.Join(s.FeedDir, "*.parsed.ndjson"))
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, p := range parsed {
		name := strings.TrimSuffix(filepath.Base(p), ".parsed.ndjson")
		if !feedset.ValidStem(name) || slices.ContainsFunc(feeds, func(f dnsblSource) bool { return f.stem == name }) {
			continue
		}
		files, err := filepath.Glob(filepath.Join(s.FeedDir, name+".*"))
		if err != nil {
			return removed, err
		}
		files = append(slices.DeleteFunc(files, func(f string) bool { return f == p }), p)
		for _, f := range files {
			info, err := dnsblLstat(f)
			if errors.Is(err, fs.ErrNotExist) || err == nil && info.IsDir() {
				continue
			}
			if err != nil { // before the parsed rows, which come last: the next Update finds the feed again
				return removed, err
			}
			if err := dnsblRemove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return removed, err
			}
		}
		removed = append(removed, name)
	}
	return removed, nil
}

// dnsblipLists reads DNSBLIP's lists (pfblockerng_apply.inc, "Collect all DNSBL IP feeds"): each family's side lists of
// the configured feeds concatenated in the order of today's <feed>_<v4|v6>.ip names, empty when there is none (no
// placeholder, owner 2026-11-23), in ListDir; one for each of sets, DNSBLIP's.
func (s DNSBLSet) dnsblipLists(feeds []dnsblSource, sets []GeoSet) ([]dnsblipList, error) {
	var lists []dnsblipList
	for _, set := range sets {
		v := ipset.Family(short(set.Family))
		var files []ipset.Feed
		read := map[string]bool{}
		for _, f := range feeds {
			if !feedstage.ValidName(f.Name) || !feedset.ValidStem(f.stem) || read[f.stem] {
				continue
			}
			read[f.stem] = true
			b, err := os.ReadFile(filepath.Join(s.FeedDir, f.stem+".parsed."+string(v)+".ip"))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			text := string(b)
			if v == ipset.V6 {
				text = withoutUnspecified(text)
			}
			files = append(files, ipset.Feed{Name: f.Name + "_" + string(v), Text: text})
		}
		var body []byte
		if len(files) > 0 {
			body = []byte(ipset.DNSBLIP(v, "", files).Content)
		}
		set.Path = filepath.Join(s.ListDir, set.Alias+".txt")
		lists = append(lists, dnsblipList{set, body})
	}
	return lists, nil
}

// withoutUnspecified is an IPv6 list without its unspecified '::' rows (issue #4469): the parse collects none now, but a
// list written before that may still hold one, and the IP sets would raise member_refused for it. dnsblipLists applies it
// to each feed's side list an unchanged download reuses; the IP sets (ipsets.go, groups) apply it to DNSBLIP_v6.txt
// before the Suppression CIDR Limit, for a list a DNSBL build wrote before the fix and an ip Update reads unchanged.
func withoutUnspecified(text string) string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		if !feedparse.UnspecifiedIPv6(strings.TrimSuffix(line, "\n")) {
			b.WriteString(line)
		}
	}
	return b.String()
}

// dnsblipClass is the list class of DNSBLIP's action, "" for none (Disabled).
func dnsblipClass(action string) string {
	verb, _, _ := strings.Cut(strings.TrimPrefix(action, "Alias_"), "_")
	return map[string]string{"Deny": "deny", "Permit": "permit", "Match": "match", "Native": "native"}[verb]
}

// dnsblActive is whether DNSBL is active, as pfb_dnsbl_active() decides.
func dnsblActive(settings map[string]map[string]any) bool {
	return settingBool(settings["policy/dnsbl"], "enabled") && settingBool(settings["dns"], "pfbDnsEnabled")
}

// dnsblipSets are DNSBLIP's sets, IPv4 then IPv6, without their lists; none while DNSBL is not active or DNSBLIP's action is
// Disabled.
func dnsblipSets(settings map[string]map[string]any) []GeoSet {
	action := settingText(settings["policy/dnsbl"], "dnsblIpAction")
	class := dnsblipClass(action)
	if !dnsblActive(settings) || class == "" {
		return nil
	}
	var sets []GeoSet
	for _, v := range []ipset.Family{ipset.V4, ipset.V6} {
		sets = append(sets, GeoSet{Alias: "DNSBLIP_" + string(v), Group: "DNSBLIP", Family: "ip" + string(v), Action: action, ListClass: class})
	}
	return sets
}

// standingDNSBLIP is DNSBLIP's sets as the last DNSBL build wrote their lists in listDir, for an Update that builds no
// DNSBL (an ip scope): unchanged; none while DNSBL is not active or DNSBLIP's action is Disabled, and none of a family
// whose list no build wrote.
func standingDNSBLIP(settings map[string]map[string]any, listDir string) []GeoSet {
	sets := []GeoSet{}
	for _, s := range dnsblipSets(settings) {
		s.Path = filepath.Join(listDir, s.Alias+".txt")
		if _, err := os.Stat(s.Path); !errors.Is(err, fs.ErrNotExist) {
			sets = append(sets, s)
		}
	}
	return sets
}

// writeDNSBLIP writes each list that changed, or removes both lists when there are none, and returns the sets.
func (s DNSBLSet) writeDNSBLIP(lists []dnsblipList) ([]GeoSet, error) {
	sets := []GeoSet{}
	if len(lists) == 0 {
		var err error
		for _, v := range []ipset.Family{ipset.V4, ipset.V6} {
			if e := os.Remove(filepath.Join(s.ListDir, "DNSBLIP_"+string(v)+".txt")); !errors.Is(e, fs.ErrNotExist) {
				err = errors.Join(err, e)
			}
		}
		return sets, err
	}
	for _, l := range lists {
		l.set.Changed = !sameContent(l.set.Path, l.body)
		if l.set.Changed {
			staged, err := stageFile(l.set.Path, l.body)
			if err != nil {
				return sets, err
			}
			if err := os.Rename(staged, l.set.Path); err != nil {
				os.Remove(staged)
				return sets, err
			}
		}
		sets = append(sets, l.set)
	}
	return sets, nil
}

// mechanismFlag is pfb_dnsbl_mechanism_flag(): a DNSBL logging mechanism as the manifest's log flag.
func mechanismFlag(mechanism string) string {
	if flag, ok := map[string]string{"disabled": "2", "nxdomain_log": "3", "nxdomain": "4", "nodata_log": "5", "nodata": "6"}[mechanism]; ok {
		return flag
	}
	return "0"
}

func settingText(m map[string]any, key string) string { v, _ := m[key].(string); return v }

func settingBool(m map[string]any, key string) bool { v, _ := m[key].(bool); return v }

// settingItems is the key of each item of a list field.
func settingItems(v any, key string) []string {
	var out []string
	for _, item := range rows(v) {
		out = append(out, settingText(item, key))
	}
	return out
}

// regexCapMessage is the issue of a deny feed the build serves no regex rule of, over a per-feed regex cap: what holds
// the rules, and the cap it is over (the rule count, which counts every rule, when that is over).
func regexCapMessage(over decider.RegexFeedRefusal) string {
	list := "its download"
	if over.Custom {
		list = "the custom list"
	}
	if over.Rules > regexrules.REGEX_FEED_MAX_RULES {
		return fmt.Sprintf("its staged list holds %d regex rules, over the cap of %d per feed: none of its regex rules is "+
			"served until %s is within the caps", over.Rules, regexrules.REGEX_FEED_MAX_RULES, list)
	}
	return fmt.Sprintf("its staged list holds regex rules of %d instructions in all, over the ceiling of %d per feed: none "+
		"of its regex rules is served until %s is within the caps", over.Insts, regexrules.REGEX_FEED_MAX_INSTS, list)
}
