// Package worklist decides the Core Updater's work for one Update (spec §3, stages 3 and 6, and the decision of stage 7):
// which feeds stage 6 checks, in which order, what each feed the per-feed stage runs is handed (feedstage.Change), the
// outcomes stage 17 reports, and whether the pass applies or does not run. It ports the
// former PHP pfb_core_update_run() routing, pfblockerng_sync_cron() walk and pfb_update_check(), held to the corpus
// tests/updateloop/fixtures/worklist/scenarios.json. Its only I/O is the feed folders: feedstage.Recover, the probe, the
// fail marker "<name>.fail" the stage leaves after a failed download (read; removed only where the walk consumes it),
// and "<name>.probe.src", the source a kept probe body was fetched from. Core keeps no update marker: a change that is not
// built leaves the baseline's validators as they were, so the next probe finds it again.
package worklist

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// Decision is stage 7's answer.
type Decision string

const (
	Now     Decision = "now"     // the pass runs and applies (the former PHP sync_package_pfblockerng(), noupdates included)
	Nothing Decision = "nothing" // a scheduled or retry Update with nothing due: no pass at all
)

// The outcomes stage 17 reports for a checked feed (update.Result.Outcomes).
const (
	OutcomeSuccess       = "success"
	OutcomeRetryCapReach = "retry-cap-reached"
)

// Input is what Build reads. Every path is the stages'.
type Input struct {
	// Trigger, Scope, Force and Feeds are the Update's request (update.Request): trigger scheduled, retry, manual or apply;
	// a manual one's scope (ip, dnsbl, both) and force (none, parse, download, both). The other triggers' scope and force
	// are not read: Core never sends them, and today's program reads them as both and none.
	Trigger, Scope, Force string
	AllFeeds              bool     // a forced download (force download or both) takes the feeds that keep their list too (keepsList)
	Feeds                 []string // the feed ids a scheduled or retry Update names
	// PendingFeeds are the feeds earlier Updates left to the apply (Plan.PendingFeeds), which the Core Updater's state
	// carries (sub-slice 9i).
	PendingFeeds []string
	// Settings are the projections as Store.GetClear answers them: feeds/ipv4, feeds/ipv6 and feeds/dnsbl.
	Settings map[string]map[string]any
	// Stages are the per-feed stages by kind (ipv4, ipv6, dnsbl): their Paths.FeedDir is the kind's feed folder, their
	// Fetcher makes the probe. Two kinds may share a folder.
	Stages map[string]*feedstage.Stage
	// ExtrasChanged: an Extra of this Update changed its data (today's $dcc_changed).
	ExtrasChanged bool
	// ApplyOwed: an apply is owed (issue #4598, issue #5909), until one of both scopes succeeds.
	// ChangeWaits: a saved change waits for one. With either, a scheduled or retry Update also does what an apply does (issue #6095).
	ApplyOwed, ChangeWaits bool
	// GeoIPChanged: this Update's GeoIP conversion changed the country lists (the Extras stage, sub-slice 9f; today's
	// geoip.update).
	GeoIPChanged bool
	// ManifestMissing: the DNSBL manifest is absent while the DNSBL hosts module is on, as pfb_core_update_retry_due()
	// reads it; supplied by the Core Updater (sub-slice 9i) from the DNSBL publication (sub-slice 9g).
	ManifestMissing bool
	// SkipFeed is the skipfeed limit (0: none, ingest.skipFeedLimit) and Failures the failed downloads of each feed today, by
	// its name, before this Update, as the Core Updater's state counts them (today's pfb_failures() greps the error log).
	SkipFeed int
	Failures map[string]int
	// Unmade are the feeds without a saved download that an Update tried today and that failed otherwise than Failures counts, such as at
	// their parse: no quarter hour of the day tries one again because its download is missing (issue #6116).
	Unmade []string
	// BlacklistDir is the database folder ($pfb['dbdir']) the Extras stage publishes each Blacklist provider into: the
	// category <id>/<id>_<category> and, after a new download, the provider's update marker <id>/<id>.update. Each
	// selected category of schedule's categoryProviders (Settings["schedule"], categoryUpdates on) is a DNSBL feed
	// "<title>_<category>" read from that file, as today's pass lists it; empty: no category is run.
	BlacklistDir string
}

// Item is one feed the per-feed stage runs, in walk order, or one it must not run (Stopped).
type Item struct {
	Feed   feedstage.Feed
	Change feedstage.Change
	// Checked: stage 6 checked the feed (the former PHP pfb_update_check()), with a probe unless its markers or format decided.
	Checked bool
	// Probed: that check ran a probe of the feed's source, which did not fail. An unchanged verdict is an answer of the source; a changed
	// one need not be: the probe asks no self-hosted source, and takes a driver that failed and a file it cannot read as changed.
	Probed  bool
	Outcome string // OutcomeSuccess, OutcomeRetryCapReach or "": what stage 17 reports for the feed
	// Stopped is why the feed is not run this Update (its folder could not be recovered, or a kept probe or a fail marker
	// could not be handled): no change and no outcome, so the occurrence stays pending.
	Stopped string
	// Reparse: the item is there only because a changed setting makes another list of the feed's saved download (issue #5909). The
	// caller leaves it out of the pending feeds, which are downloaded, and records an apply owed instead.
	Reparse bool
	// Marker is a Blacklist category's provider update marker, when it exists: the caller removes it once every category
	// of the provider ran without failing or stopping, as today's pass consumes it.
	Marker string
}

// Plan is the work list and stage 7's decision.
type Plan struct {
	Items    []Item
	Decision Decision
	// Refused are the feeds an apply does not run, of which a list script cannot run: the caller reports that (RefusedListScripts).
	Refused []feedstage.Feed
	// PendingFeeds are the feeds still pending once this plan is run: the caller's next state (Input.PendingFeeds). A plan
	// that builds hands every pending feed it can to the stage: as changed, unless the walk checked it, whose verdict stands;
	// a feed that keeps its list (keepsList) is held, and counts as built, as does a feed its check found unchanged or past the retry
	// cap (its fail marker consumed, as today, so no later Update builds it past the cap). What stays are the feeds it could
	// not build and that can be built later without a settings change: outside the scope, under a Reload, failed by its
	// check, or stopped for a reason that can clear (its folder unrecoverable, its kept probe or its fail marker not
	// handled); and, but for an apply, every feed of a group not updated Never that waits for a value of its credential set, so
	// that it runs once the value is there (issue #4983). A feed that can never be built without a settings change is dropped: it left the settings, its name is no
	// word, the stage refuses its source (feed_source_invalid: today's "Invalid URL" and the like; not a refusal of the
	// stage's own configuration, which clears when the Core Updater's paths change), or it is a whois or asn feed whose
	// source today's check refuses while its list stands. A stopped feed stays pending but makes no scheduled Update due by
	// itself.
	PendingFeeds []string
}

var kinds = []string{"ipv4", "ipv6", "dnsbl"}

type candidate struct {
	feed   feedstage.Feed
	stage  *feedstage.Stage
	dir    string
	walked bool   // a feed every walk visits: a feed row of a group not updated Never
	stop   string // why the feed is stopped before any file of it is read: its folder or its name
	marker string // a Blacklist category's provider update marker
}

type builder struct {
	ctx        context.Context
	in         Input
	recovered  map[string]error // Recover's answer per feed folder
	configured []string         // the feed ids of the settings, in walk order
	pending    map[string]bool  // the feeds to build: Input.PendingFeeds, and every geoip feed after a GeoIP change
}

// Build decides the work of one Update, after the lifetime lock and the snapshot. It writes only the record of a kept
// probe body's source, by a rename, and it drops a kept probe body whose source is not the feed's now (issue #4038).
func Build(ctx context.Context, in Input) (Plan, error) {
	if (in.Trigger == "scheduled" || in.Trigger == "retry") && (in.ApplyOwed || in.ChangeWaits) {
		return buildBoth(ctx, in)
	}
	b := &builder{ctx: ctx, in: in, recovered: map[string]error{}}
	scope := "both"
	if in.Trigger == "manual" {
		switch {
		case !slices.Contains([]string{"ip", "dnsbl", "both"}, in.Scope):
			return Plan{}, fmt.Errorf("scope %q is no Update scope", in.Scope)
		case !slices.Contains([]string{"none", "parse", "download", "both"}, in.Force):
			return Plan{}, fmt.Errorf("force %q is no Update force", in.Force)
		}
		scope = in.Scope
	} else if !slices.Contains([]string{"scheduled", "retry", "apply"}, in.Trigger) {
		return Plan{}, fmt.Errorf("trigger %q is no Update trigger", in.Trigger)
	}
	b.pending = map[string]bool{}
	for _, f := range b.feeds("both") {
		if !f.Custom && f.marker == "" {
			b.configured = append(b.configured, f.ID)
			b.pending[f.ID] = feedstage.ValidName(f.Name) &&
				(slices.Contains(in.PendingFeeds, f.ID) || in.GeoIPChanged && f.Format == "geoip")
		}
	}
	var want func(id string) bool
	if in.Trigger == "apply" {
		// an apply reads the folders of the kinds it has a stage for: it runs the pending feeds, every feed whose list was never
		// published (a group a page save or an HA receive added), every feed that a changed setting makes another list of, from its saved
		// download (issue #5909), the custom lists (#3977: a page save's apply rebuilds a
		// custom list it edited; one left as it was compares equal), and the Blacklist categories of a provider downloaded anew
		// (#5500: a download no Update has built yet) or never published, from the file the provider's folder holds (#5555)
		want = func(id string) bool {
			kind, _, _ := strings.Cut(id, ":")
			return b.pending[id] || kind == "custom" || in.Stages[kind] != nil || kind == "blacklist" && in.Stages["dnsbl"] != nil
		}
	}
	cands, err := b.candidates(scope, want)
	if err != nil {
		return Plan{}, err
	}
	if in.Trigger != "manual" {
		for _, c := range cands {
			if c.capped() { // only a manual Update asks its source again today; it leaves pending, as a feed that its check finds so does
				delete(b.pending, c.feed.ID)
			}
		}
	}
	all := cands
	if in.Trigger == "apply" {
		cands = nil // those of all that it runs whatever their settings
		for _, c := range all {
			if !c.feed.Custom && c.marker == "" && c.stop == "" && !b.never(c) && !fetched(c) && !c.capped() {
				b.pending[c.feed.ID] = true
			}
			if source, ok := probeIdentity(c); ok && c.stop == "" && fetched(c) && !present(c.path(feedstage.CopySource)) {
				_ = dropStaleValidators(c, source) // a download of before the record gets one; without it the next apply tries again
			}
			if b.pending[c.feed.ID] || c.feed.Custom || c.marker != "" && (present(c.marker) || unpublished(c)) ||
				c.stop == "feed_folder_unrecoverable" { // nothing can be compared: reported, and a later apply compares
				cands = append(cands, c)
			}
		}
	}
	var plan Plan
	switch {
	case in.Trigger == "scheduled" || in.Trigger == "retry":
		plan = b.scheduled(cands)
	case in.Trigger == "apply":
		// the pending feeds, which settle adds, the custom lists, as a pass runs them, and the categories of a new download, as
		// the walk runs them (a stopped one carries the marker, which keeps it), or never published: no probe, no outcome, no
		// Extras
		plan = Plan{Decision: Now}
		for _, c := range cands {
			switch {
			case c.stop == "feed_folder_unrecoverable":
				plan.Items = append(plan.Items, b.prepare(c, feedstage.Change{}))
			case c.feed.Custom:
				plan.Items = append(plan.Items, b.prepare(c, feedstage.Change{Force: "none"}))
			case c.marker != "":
				plan.Items = append(plan.Items, b.prepare(c, feedstage.Change{Verdict: feedstage.VerdictChanged, Force: "none"}))
			}
		}
	case in.Force == "none" || in.Force == "parse":
		plan = b.pass(cands, in.Force)
	default:
		// A Force Check walks the feeds and every Custom List of the scope and hands the stage the force, which downloads
		// (the former PHP pfblockerng_sync_cron() with $force_all; the stage drops the validators, and for both the digests, as
		// pfb_force_clear_validators()).
		plan = b.walk(cands, true, nil)
	}
	plan = b.settle(plan, cands)
	if in.Trigger == "apply" || in.Trigger == "manual" {
		plan = b.followSettings(plan, all)
	}
	return plan, nil
}

// followSettings has the plan of an apply or a manual Update parse the saved download of each of cands whose settings changed and that it does
// not run, or stopped (issues #5909, #6095). The run of any other follows its settings, also when its download fails (feedstage.Stage.Run). Of the feeds that an apply does not run it reports those of which a list script cannot run.
func (b *builder) followSettings(plan Plan, cands []candidate) Plan {
	items := map[string]Item{}
	for _, item := range plan.Items {
		items[item.Feed.ID] = item
	}
	var again []Item
	for _, c := range cands {
		item, runs := items[c.feed.ID]
		switch {
		case runs && item.Stopped == "":
		case c.settingsChanged():
			c.stop = "" // the saved download needs no credential
			parse := b.prepare(c, feedstage.Change{Force: "parse"})
			if keepsList(c) { // the stage follows the change, or holds one whose pre-script cannot run
				parse = b.hold(c, "none")
			}
			if parse.Reparse = parse.Stopped == ""; parse.Reparse || !runs {
				again = append(again, parse)
			}
		case b.in.Trigger == "apply" && !runs && c.stop == "" && len(c.stage.RefusedListScripts(c.feed)) > 0:
			plan.Refused = append(plan.Refused, c.feed)
		}
	}
	plan.Items = append(again, plan.Items...)
	return plan
}

// buildBoth decides the work of a scheduled or retry Update while a change waits or an apply is owed (issue #6095): what an apply does with
// the settings, then what is due. A feed that both name runs as the due one, whose check stands and whose run follows its settings whatever the
// source answers; for one that is stopped, such as without its credential, the saved download is parsed too.
func buildBoth(ctx context.Context, in Input) (Plan, error) {
	in.ApplyOwed, in.ChangeWaits = false, false
	change := in
	change.Trigger = "apply"
	plan, err := Build(ctx, change)
	if err != nil {
		return Plan{}, err
	}
	due, err := Build(ctx, in)
	if err != nil {
		return Plan{}, err
	}
	runs := map[string]Item{}
	for _, item := range due.Items {
		runs[item.Feed.ID] = item
	}
	plan.Items = slices.DeleteFunc(plan.Items, func(item Item) bool {
		again, ok := runs[item.Feed.ID]
		return ok && (!item.Reparse || again.Stopped == "")
	})
	plan.Items = append(plan.Items, due.Items...)
	plan.Refused = slices.DeleteFunc(plan.Refused, func(f feedstage.Feed) bool { _, ok := runs[f.ID]; return ok })
	for _, id := range due.PendingFeeds {
		if !slices.Contains(plan.PendingFeeds, id) {
			plan.PendingFeeds = append(plan.PendingFeeds, id)
		}
	}
	return plan, nil
}

// buildable reports whether a pending feed of cands can be built now: one stopped already makes no Update due.
func (b *builder) buildable(cands []candidate) bool {
	return slices.ContainsFunc(cands, func(c candidate) bool { return b.pending[c.feed.ID] && c.stop == "" && !b.never(c) })
}

// never reports whether c can never be built without a settings change: the stage refuses its source
// (feed_source_invalid; a refusal of the stage's own configuration, such as no rsync program or no GeoIP folder, clears
// when the Core Updater's paths change), or it is a whois or asn feed whose source today's check refuses while its list
// stands (a name that is no word is never pending).
func (b *builder) never(c candidate) bool {
	if c.feed.Custom {
		return false
	}
	if c.feed.Format != "whois" && c.feed.Format != "asn" {
		_, reason := c.stage.Request(c.feed)
		return reason == "feed_source_invalid"
	}
	return refusedListSource(c)
}

// refusedListSource reports whether c is a whois or asn feed whose source today's check refuses while its list stands:
// today's pass reuses the list, which a stage run would resolve again, so the feed is not run.
func refusedListSource(c candidate) bool {
	return (c.feed.Format == "whois" || c.feed.Format == "asn") && !validListSource(c.feed) && c.stop == "" &&
		feedstage.ListsPublished(c.dir, c.feed)
}

func keepsList(c candidate) bool { return feedstage.KeepsList(c.dir, c.feed) }

// stillPending are the feeds of the settings, in walk order, pending or waiting for a value of their credential set, and not done,
// without those that can never be built.
func (b *builder) stillPending(cands []candidate, done map[string]bool) []string {
	never, waits := map[string]bool{}, map[string]bool{}
	for _, c := range cands {
		never[c.feed.ID], waits[c.feed.ID] = b.never(c), c.walked && c.stop == "credential_missing" && !keepsList(c)
	}
	var out []string
	for _, id := range b.configured {
		if (b.pending[id] || waits[id]) && !done[id] && !never[id] {
			out = append(out, id)
		}
	}
	return out
}

// settle hands every pending feed of a plan that builds to the stage, and sets what stays pending.
func (b *builder) settle(plan Plan, cands []candidate) Plan {
	if plan.Decision == Nothing {
		plan.PendingFeeds = b.stillPending(cands, nil)
		return plan
	}
	items := map[string]Item{}
	for _, item := range plan.Items {
		items[item.Feed.ID] = item
	}
	plan.Items = nil
	done := map[string]bool{}
	for _, c := range cands {
		item, ok := items[c.feed.ID]
		if b.pending[c.feed.ID] && !b.never(c) {
			item, done[c.feed.ID] = b.build(c, item, ok)
			ok = true
		}
		if ok {
			plan.Items = append(plan.Items, item)
		}
	}
	plan.PendingFeeds = b.stillPending(cands, done)
	return plan
}

// build is the item of a pending feed, and whether it leaves pending: a feed the plan runs anyway is handed to the stage
// as changed, unless its force already downloads it, a Reload parses it from the baseline, or the walk checked it, whose
// verdict stands (past the retry cap or failed, it stays pending); a feed that keeps its list (keepsList) is held, as the walk
// holds one on Hold.
func (b *builder) build(c candidate, item Item, planned bool) (Item, bool) {
	held := c.stop == "" && keepsList(c)
	switch {
	case !planned && held:
		item = b.hold(c, "none")
		return item, item.Stopped == ""
	case !planned && transfers(c.feed):
		// A refusal of the stage's own configuration (no rsync program) fails the feed, as the walk's check does, and
		// keeps it pending until the configuration clears (a refused source is never pending here).
		if _, reason := c.stage.Request(c.feed); reason != "" {
			return b.prepare(c, feedstage.Change{Verdict: feedstage.VerdictFailed, Reason: reason, Force: "none"}), false
		}
		fallthrough
	case !planned:
		item = b.prepare(c, feedstage.Change{Verdict: feedstage.VerdictChanged, Force: "none"})
		return item, item.Stopped == ""
	case item.Stopped != "" || item.Change.Force == "parse":
		return item, false
	case held:
		item = b.consumeFail(c, item)
		item.Change.Verdict = feedstage.VerdictUnchanged
		return item, item.Stopped == ""
	case item.Change.Force == "download" || item.Change.Force == "both":
		return item, true
	case item.Checked:
		return item, item.Change.Verdict != feedstage.VerdictFailed
	}
	item.Change.Verdict, item.Change.Reason = feedstage.VerdictChanged, ""
	return item, true
}

// hold is the walk's rule for a held feed that keeps its list (KeepsList): not checked and not built. The stage removes a fail marker only
// after a download, which a held feed makes only when all feeds are forced, so the walk consumes it for every held feed, as today's does: else the
// marker would make every later scheduled Update due.
func (b *builder) hold(c candidate, force string) Item {
	return b.consumeFail(c, b.prepare(c, feedstage.Change{Verdict: feedstage.VerdictUnchanged, Force: force}))
}

// consumeFail removes a held feed's fail marker, and stops the feed when it cannot.
func (b *builder) consumeFail(c candidate, item Item) Item {
	if item.Stopped == "" && removeIfExists(c.path(".fail")) != nil {
		return Item{Feed: c.feed, Stopped: "fail_marker_remove_failed"}
	}
	return item
}

// scheduled is pfb_core_update_scheduled(): a walk when a feed is named, a fail marker or the missing DNSBL manifest asks
// for one, else the pass of a changed Extra, else a walk for the feeds whose saved download is missing (issue #6116).
func (b *builder) scheduled(cands []candidate) Plan {
	due := len(b.in.Feeds) > 0 || b.in.ManifestMissing || b.buildable(cands) || slices.ContainsFunc(cands, func(c candidate) bool {
		return c.walked && c.stop == "" && present(c.path(".fail")) || c.downloaded()
	})
	missing := false
	for _, c := range cands {
		if b.downloadMissing(c) {
			b.pending[c.feed.ID], missing = true, true // settle hands it to the stage
		}
	}
	switch {
	case due || missing && !b.in.ExtrasChanged: // the pass comes to every feed
		pending := map[string]bool{}
		for _, id := range b.in.Feeds {
			pending[id] = true
		}
		return b.walk(cands, false, pending)
	case !b.in.ExtrasChanged:
		return Plan{Decision: Nothing}
	}
	return b.pass(cands, "none")
}

// DownloadMissing reports whether a scheduled Update of in downloads a feed because its saved download is missing (issue #6116). It writes
// nothing, and it reads of in only Settings, Stages, SkipFeed, Failures and Unmade.
func DownloadMissing(in Input) bool {
	b := &builder{in: in}
	return slices.ContainsFunc(b.feeds("both"), func(f listed) bool {
		stage := in.Stages[f.Kind]
		return feedstage.ValidName(f.Name) && b.downloadMissing(candidate{feed: f.Feed, stage: stage, dir: stage.Paths.FeedDir, marker: f.marker})
	})
}

// downloadMissing reports whether c is downloaded at a quarter hour, though it is not due, as its saved download is missing: not with
// scheduled updates off, though an Extra starts an Update then too, and not past the retry cap, which here holds for country data as well.
func (b *builder) downloadMissing(c candidate) bool {
	if on, known := b.in.Settings["schedule"]["scheduledUpdates"].(bool); known && !on {
		return false
	}
	if c.feed.Custom || c.marker != "" || c.stop != "" || b.capPassed(c.feed.Name) || slices.Contains(b.in.Unmade, c.feed.ID) ||
		present(c.path(".orig")) || keepsList(c) {
		return false
	}
	if c.feed.Format == "whois" || c.feed.Format == "asn" {
		return validListSource(c.feed)
	}
	_, refused := c.stage.Request(c.feed)
	return refused == ""
}

// capPassed reports whether the feed so named failed as often today as the skipfeed limit allows.
func (b *builder) capPassed(name string) bool {
	return b.in.SkipFeed != 0 && b.in.Failures[name] >= b.in.SkipFeed
}

// fetched reports whether c's lists and the download they came from are there: lists put back after a reboot have none (#5002).
func fetched(c candidate) bool {
	return feedstage.ListsPublished(c.dir, c.feed) && present(c.path(".orig"))
}

// settingsChanged reports whether the list of c, which is no Custom List, was made of its saved download with other settings than its own.
func (c candidate) settingsChanged() bool {
	return (c.stop == "" || c.stop == "credential_missing") && !c.feed.Custom && fetched(c) && c.stage.SettingsChanged(c.feed)
}

// capped reports whether the source of c is not asked again today: a transferred feed past the retry cap. A geoip feed asks no source.
func (c candidate) capped() bool {
	return c.feed.SkipFeedPassed && transfers(c.feed) && c.feed.Format != "geoip"
}

// unpublished reports whether c is a Blacklist category that can run and was never published, whose file the provider's
// folder holds: a category the download lacks is left to the provider's next download, which runs and reports it.
func unpublished(c candidate) bool {
	return c.stop == "" && !fetched(c) && regularExists(strings.TrimPrefix(c.feed.Source, "file://"))
}

// pass is a pass without a check (the former PHP sync_package_pfblockerng() called directly): every feed of the scope, a feed
// with a fail marker or without its lists downloaded, any other reused, or every one parsed again
// for force parse, which takes the text of a typed Custom List from the settings in an Update of both scopes.
func (b *builder) pass(cands []candidate, force string) Plan {
	plan := Plan{Decision: Now}
	for _, c := range cands {
		capped := b.in.Trigger != "manual" && c.capped() // the source is not asked again today
		switch {
		case capped && !present(c.path(".orig")):
			continue
		case force != "parse" && c.stop == "" && keepsList(c):
			plan.Items = append(plan.Items, b.hold(c, force)) // as the walk holds it; a Reload holds none
			continue
		case refusedListSource(c) && (force != "parse" || !regularExists(c.path(".orig"))):
			// A Reload parses a saved baseline again without resolving the source.
			plan.Items = append(plan.Items, Item{Feed: c.feed, Stopped: "feed_source_invalid"}) // as the check stops it
			continue
		}
		change := feedstage.Change{Force: force}
		if force == "parse" && b.in.Scope == "both" && c.feed.Custom && !c.feed.WhoisConvert {
			// This Reload settles a pending change: the stage takes a typed list from the settings, with nothing to download (issue #5831).
			change.Force = "download"
		}
		// A custom list compares its own text, and a Reload reads no verdict (feedstage).
		if !c.feed.Custom && force == "none" {
			change.Verdict = feedstage.VerdictUnchanged
			if c.stop == "" && !capped && (present(c.path(".fail")) || !fetched(c) || c.downloaded()) {
				change.Verdict = feedstage.VerdictChanged
			}
		}
		plan.Items = append(plan.Items, b.prepare(c, change))
	}
	return plan
}

// walk is the former PHP pfblockerng_sync_cron(): a scheduled walk checks the feeds Core named and those with a fail marker. A forced
// download (forceAll) runs, unchecked, the feeds of the scope and every Custom List (issue #5718), but of a group updated Never only a feed
// that lacks its list or its saved download, or that force both parses again, unless AllFeeds takes all (issue #5857).
func (b *builder) walk(cands []candidate, forceAll bool, pending map[string]bool) Plan {
	force := "none"
	if forceAll {
		force = b.in.Force
	}
	all := forceAll && b.in.AllFeeds
	plan := Plan{Decision: Now}
	for _, c := range cands {
		id := c.feed.ID
		selected := forceAll || pending[id]
		switch {
		case c.marker != "":
			// A category is never checked: built after its provider's download, or by a Force Check.
			// a stopped one stays in the plan, carrying the marker, which keeps it unconsumed
			if forceAll || present(c.marker) {
				plan.Items = append(plan.Items, b.prepare(c, feedstage.Change{Verdict: feedstage.VerdictChanged, Force: force}))
			}
			continue
		case !c.walked && !all && !(forceAll && (c.feed.Custom || force == "both" || !fetched(c))):
			continue
		case !all && c.stop == "" && keepsList(c):
			// The stage holds it, or for force both parses it again. A named feed is a success; a held feed that cannot be prepared is
			// reported, named or not.
			item := b.hold(c, force)
			if item.Stopped == "" && pending[id] {
				item.Outcome = OutcomeSuccess
			}
			if selected || item.Stopped != "" {
				plan.Items = append(plan.Items, item)
			}
			continue
		case !selected && (c.stop != "" || !present(c.path(".fail"))):
			continue
		}
		item := b.prepare(c, feedstage.Change{Force: force, AllFeeds: all})
		if item.Stopped == "" && !forceAll {
			v := b.check(c)
			item.Change.Verdict, item.Change.Reason, item.Outcome, item.Stopped = v.verdict, v.reason, v.outcome, v.stop
			item.Checked, item.Change.Checked, item.Probed = v.stop == "", v.stop == "", v.probed
			if v.stop != "" {
				item.Change = feedstage.Change{}
			}
		}
		plan.Items = append(plan.Items, item)
	}
	return plan
}

// prepare is the item of a feed with change, its kept probe body and the published copy's validators dropped when they are of
// another source. A feed it cannot prepare is stopped, with no change.
func (b *builder) prepare(c candidate, change feedstage.Change) Item {
	item := Item{Feed: c.feed, Change: change}
	switch source, ok := probeIdentity(c); {
	case c.stop != "":
		item = Item{Feed: c.feed, Stopped: c.stop}
		if c.stop == "credential_missing" {
			item.Outcome = OutcomeRetryCapReach // settles the occurrence: else the feed is due again each quarter hour
		}
	case ok && dropStaleProbe(c, source) != nil, dropStaleValidators(c, source) != nil:
		item = Item{Feed: c.feed, Stopped: "probe_unavailable"}
	}
	if c.marker != "" && present(c.marker) {
		item.Marker = c.marker
	}
	return item
}

// downloaded reports whether c is a Blacklist category whose provider the Extras stage downloaded anew.
func (c candidate) downloaded() bool { return c.marker != "" && c.stop == "" && present(c.marker) }

// verdict is what check decided for one feed: stage 6's answer, the outcome, or why the feed stops.
type verdict struct {
	verdict feedstage.Verdict
	reason  string
	outcome string
	stop    string
	probed  bool // Item.Probed
}

// changed is a change found: today's "Update found".
func changed(outcome string) verdict {
	return verdict{verdict: feedstage.VerdictChanged, outcome: outcome}
}

// check is the former PHP pfb_update_check() for a feed of a scheduled walk, rule by rule in today's order.
func (b *builder) check(c candidate) verdict {
	f := c.feed
	switch f.Format {
	case "whois", "asn":
		// Resolved again every run (today's "Update found"). A source today's check refuses ("Invalid WHOIS", "Invalid
		// ASN") gives no outcome: today's pass reuses a published list, which a stage run would resolve again, so the feed
		// is not run; without a list the pass downloads it and fails, as the stage's resolution does.
		switch {
		case validListSource(f):
			return changed(OutcomeSuccess)
		case refusedListSource(c):
			return verdict{stop: "feed_source_invalid"}
		}
		return changed("")
	}
	request, reason := c.stage.Request(f)
	if reason != "" {
		return verdict{verdict: feedstage.VerdictFailed, reason: reason} // today's "Invalid URL": no outcome
	}
	if f.Format == "geoip" {
		// Read on this machine, so the cap spares no source; past it the stage leaves no fail marker, and nothing retries the feed.
		return changed(OutcomeSuccess)
	}
	if b.capPassed(f.Name) {
		// Not downloaded, so no stage run removes the marker: consumed here, as the former PHP pfb_update_check() did.
		if removeIfExists(c.path(".fail")) != nil {
			return verdict{stop: "fail_marker_remove_failed"}
		}
		return verdict{verdict: feedstage.VerdictUnchanged, outcome: OutcomeRetryCapReach}
	}
	if present(c.path(".fail")) || !feedstage.ListsPublished(c.dir, f) {
		return changed("") // a failed or missing list is downloaded, with no outcome until it succeeds
	}
	info, err := os.Lstat(c.path(".orig"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return changed(OutcomeSuccess)
	case err != nil || !info.Mode().IsRegular():
		return verdict{verdict: feedstage.VerdictFailed, reason: "baseline_unavailable"}
	case f.Format == "rsync":
		return changed(OutcomeSuccess)
	}
	probe := c.stage.Fetcher.Probe(b.ctx, feedfetch.Feed{Dir: c.dir, Name: f.Name}, request)
	switch probe.Decision {
	case feedfetch.Unchanged:
		// The source has the bytes of the saved download, which is its own from now on.
		if source, ok := probeIdentity(c); ok {
			if recorded, err := readRecord(c.path(feedstage.CopySource)); (err != nil || recorded != source) &&
				writeWhole(c.path(feedstage.CopySource), source) != nil {
				_ = dropStaleValidators(c, source) // the probe left the new source's
				return verdict{stop: "probe_source_write_failed"}
			}
		}
		return verdict{verdict: feedstage.VerdictUnchanged, outcome: OutcomeSuccess, probed: true}
	case feedfetch.Changed:
		if source, ok := probeIdentity(c); ok && regularExists(c.path(".probe")) &&
			writeWhole(c.path(feedstage.ProbeSource), source) != nil {
			return verdict{stop: "probe_source_write_failed"}
		}
		v := changed(OutcomeSuccess)
		v.probed = true
		return v
	}
	// No outcome keeps the occurrence pending, so the retry names the feed again; the stage owns the fail marker.
	return verdict{verdict: feedstage.VerdictFailed, reason: cmp.Or(probe.Reason, "feed_probe_failed")}
}

// validListSource is today's check of a whois feed's domain (PFB_FILTER_DOMAIN) or an asn feed's AS number, cut at its
// first space.
func validListSource(f feedstage.Feed) bool {
	source, _, _ := strings.Cut(f.Source, " ")
	source = strings.Trim(source, " \t\n\r\x00\x0b")
	if source == "" || strings.ContainsFunc(source, func(r rune) bool { return r < 0x21 || r == 0x7f }) {
		return false
	}
	if f.Format == "asn" {
		return !strings.ContainsFunc(source, func(r rune) bool {
			return (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
		})
	}
	return feedparse.DomainOK(source)
}

// transfers reports whether the stage transfers f's source: not a custom list, a whois or an asn feed.
func transfers(f feedstage.Feed) bool {
	return !f.Custom && f.Format != "whois" && f.Format != "asn"
}

// listed is a feed of the settings, and whether every walk (the former PHP pfblockerng_sync_cron()) visits it: a feed row of a group not
// updated Never.
type listed struct {
	feedstage.Feed
	walked bool
	marker string
	taken  bool // a Blacklist category whose feed name a configured DNSBL feed holds
}

// feeds are the feeds of the scope's kinds in today's walk order: IPv4, IPv6, DNSBL, groups and rows in config order,
// each group's custom list after its rows. A group that is Disabled and a row that is disabled or has no source are left
// out.
func (b *builder) feeds(scope string) []listed {
	var out []listed
	for _, kind := range kinds {
		if scope != "both" && (scope == "dnsbl") != (kind == "dnsbl") {
			continue
		}
		for _, group := range list(b.in.Settings["feeds/"+kind], "groups") {
			if action := text(group, "action"); action == "" || action == "Disabled" {
				continue
			}
			walked := text(group, "updateFrequency") != "Never"
			for _, row := range list(group, "entries") {
				if On(row) {
					f := feedFor(kind, group, row, b.in.Settings["credentials"])
					country := f.Format == "geoip" // it has no frequency: it is built when its data or its settings change (#6124)
					f.Never = !walked && !country
					out = append(out, listed{Feed: f, walked: walked && !country})
				}
			}
			if custom := text(group, "customList"); custom != "" {
				f := customFeedFor(kind, group, custom)
				f.Never = !walked
				out = append(out, listed{Feed: f})
			}
		}
	}
	if scope != "ip" {
		for _, c := range b.categories() {
			c.taken = slices.ContainsFunc(out, func(l listed) bool { return l.Kind == "dnsbl" && l.Name == c.Name })
			out = append(out, c)
		}
	}
	return out
}

// Enabled are the feeds of the scope ("ip", "dnsbl" or "both") that Build walks, in its order, but for a category whose name a
// configured DNSBL feed holds: what the closing report's Last Updated List Summary names. It reads only in.Settings and
// in.BlacklistDir.
func Enabled(in Input, scope string) []feedstage.Feed {
	var out []feedstage.Feed
	for _, f := range (&builder{in: in}).feeds(scope) {
		if !f.taken {
			out = append(out, f.Feed)
		}
	}
	return out
}

// categories are the selected Blacklist categories as DNSBL feeds "blacklist:<id>:<category>", provider by provider in
// settings order (today's $lists, pfblockerng_apply.inc), each named "<title>_<category>", a dash of the category an
// underscore, and read from the local file <BlacklistDir>/<id>/<id>_<category>. A title that is no word stops its
// categories (feed_name_invalid); a name a configured DNSBL feed holds stops the category (feed_name_taken), so it is never
// run against that feed's files.
func (b *builder) categories() []listed {
	schedule := b.in.Settings["schedule"]
	if on, _ := schedule["categoryUpdates"].(bool); !on || b.in.BlacklistDir == "" {
		return nil
	}
	var out []listed
	for _, p := range list(schedule, "categoryProviders") {
		id := text(p, "id")
		if selected, _ := p["selected"].(bool); !selected || id == "" || strings.ContainsAny(id, "/.") {
			continue
		}
		dir := filepath.Join(b.in.BlacklistDir, id)
		for _, raw := range strings.Split(text(p, "categories"), ",") {
			category := strings.ReplaceAll(raw, "-", "_")
			if category == "" || strings.ContainsAny(category, "/") {
				continue
			}
			name := text(p, "title") + "_" + category
			out = append(out, listed{Feed: feedstage.Feed{ID: "blacklist:" + id + ":" + raw, Kind: "dnsbl", Name: name, State: "enabled",
				Format: "auto", Source: "file://" + filepath.Join(dir, id+"_"+category)}, marker: filepath.Join(dir, id+".update")})
		}
	}
	return out
}

// candidates are the feeds of the scope with their stages, all of them or those want names. Every folder is recovered
// before any rule reads a file of it.
func (b *builder) candidates(scope string, want func(id string) bool) ([]candidate, error) {
	var out []candidate
	for _, f := range b.feeds(scope) {
		if want != nil && !want(f.ID) {
			continue
		}
		stage := b.in.Stages[f.Kind]
		if stage == nil || stage.Fetcher == nil {
			return nil, fmt.Errorf("no feed stage for %s feeds", f.Kind)
		}
		f.SkipFeedPassed = b.capPassed(f.Name)
		c := candidate{feed: f.Feed, stage: stage, dir: stage.Paths.FeedDir, walked: f.walked, marker: f.marker}
		err, done := b.recovered[c.dir]
		if !done {
			err = feedstage.Recover(c.dir)
			b.recovered[c.dir] = err
		}
		if err == nil && !f.taken && f.marker == "" && feedstage.ValidName(f.Name) {
			if err = stage.DropOtherKind(f.Feed); err == nil && stage.OtherCountry(f.Feed) {
				b.pending[f.ID] = true
			}
		}
		switch {
		case f.taken:
			c.stop = "feed_name_taken"
		case !feedstage.ValidName(f.Name):
			c.stop = "feed_name_invalid"
		case err != nil:
			c.stop = "feed_folder_unrecoverable"
		case f.Missing != nil && b.in.Force == "parse" && regularExists(c.path(".orig")),
			f.Missing != nil && !b.in.AllFeeds && keepsList(c),
			f.Missing != nil && b.in.Trigger == "apply" && !b.pending[f.ID] && fetched(c):
			// makes no request
		case f.Missing != nil:
			// Its fail marker goes: it would start a retry each quarter hour, and no retry can download the feed.
			if c.stop = "credential_missing"; removeIfExists(c.path(".fail")) != nil {
				c.stop = "fail_marker_remove_failed"
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// On reports whether an entry of a group is on and has a source: a feed its URL, a country its code.
func On(entry map[string]any) bool {
	return text(entry, "state") != "disabled" && (text(entry, "url") != "" || text(entry, "code") != "")
}

// feedFor is an entry of a group as the stage reads it: a country (#6124) has the format geoip, and its code is the source. The projection's format is the adapter's, lower-cased
// (pfb_core_feed_rows_native()): a format stored "Regex", which today's pass runs as auto, arrives as regex.
func feedFor(kind string, group, row, credentialSets map[string]any) feedstage.Feed {
	name := text(row, "header") + suffix(kind)
	f := feedstage.Feed{ID: kind + ":" + name, Kind: kind, Name: name, Group: text(group, "name"), State: text(row, "state"), Format: text(row, "format"),
		Source: text(row, "url"), PreScript: text(row, "preScript"), PostScript: text(row, "postScript"),
		SuppressionCIDR: number(group, "suppressionCidr"), Permit: kind == "dnsbl" && text(row, "action") == "permit"}
	if text(row, "kind") == "country" {
		f.Format, f.Source = "geoip", text(row, "code")
	}
	if set := text(row, "credential"); set != "" {
		request, missing := Rendered(row, credentialSets)
		f.Credential, f.Template, f.Request, f.Missing = set, template(row), &request, missing
	} else {
		f.Username, f.Password = Credentials(text(row, "credentials"))
	}
	if addr, err := netip.ParseAddr(text(group, "bindAddress")); err == nil {
		f.BindAddress = addr
	}
	if addr, err := netip.ParseAddr(text(group, "bindAddressV6")); err == nil {
		f.BindAddressV6 = addr
	}
	return f
}

// customFeedFor is a group's custom list, the feed "<group>_custom<suffix>" today's pass runs, without a script (issue #5976).
func customFeedFor(kind string, group map[string]any, custom string) feedstage.Feed {
	name := text(group, "name")
	whois, _ := group["whoisConvert"].(bool)
	return feedstage.Feed{ID: "custom:" + kind + ":" + name, Kind: kind, Name: name + "_custom" + suffix(kind), Group: name,
		State: "enabled", Format: "auto", Custom: true, CustomText: custom, WhoisConvert: whois,
		Resolved: whois && text(group, "listClass") == "deny", SuppressionCIDR: number(group, "suppressionCidr")}
}

// Rendered is the request of a feed row that names a credential set, the set's values in place, and the fields without a usable value:
// with any, or with a set that does not exist (none, not nil), there is no request.
func Rendered(row, credentialSets map[string]any) (feedcred.Request, []string) {
	values, found := setValues(credentialSets, text(row, "credential"))
	request, missing := feedcred.Render(template(row), values)
	if !found {
		missing = []string{}
	}
	return request, missing
}

// template is how a feed row that names a credential set sends its values.
func template(row map[string]any) feedcred.Template {
	t := feedcred.Template{URL: text(row, "url"), BasicUser: text(row, "basicUser"), BasicPassword: text(row, "basicPassword")}
	for _, h := range list(row, "headers") {
		t.Headers = append(t.Headers, feedcred.Header{Name: text(h, "name"), Value: text(h, "value")})
	}
	return t
}

// setValues are the values of the credential set id, by field, and whether the settings hold the set.
func setValues(sets map[string]any, id string) (values map[string]string, found bool) {
	values = map[string]string{}
	for _, set := range list(sets, "sets") {
		if text(set, "id") == id {
			found = true
			for _, v := range list(set, "values") {
				values[text(v, "name")] = text(v, "value")
			}
		}
	}
	return values, found
}

// Credentials splits a URL's userinfo as cURL reads it: percent-decoded, the password after the first colon.
func Credentials(userinfo string) (string, string) {
	if userinfo == "" {
		return "", ""
	}
	if u, err := url.Parse("http://" + userinfo + "@h"); err == nil && u.User != nil {
		password, _ := u.User.Password()
		return u.User.Username(), password
	}
	user, password, _ := strings.Cut(userinfo, ":")
	return user, password
}

func suffix(kind string) string { return map[string]string{"ipv4": "_v4", "ipv6": "_v6"}[kind] }

func (c candidate) path(suffix string) string { return filepath.Join(c.dir, c.feed.Name+suffix) }

// probeIdentity names the source a kept probe body stands for.
func probeIdentity(c candidate) (string, bool) { return c.stage.SourceIdentity(c.feed) }

// dropStaleProbe removes a kept probe body, its validators and its record unless the record names source: the next
// ingest publishes a kept body without fetching (feedfetch), so a body fetched for another source must never reach it.
func dropStaleProbe(c candidate, source string) error {
	if !present(c.path(".probe")) {
		return removeIfExists(c.path(feedstage.ProbeSource))
	}
	if recorded, err := readRecord(c.path(feedstage.ProbeSource)); err == nil && recorded == source {
		return nil
	}
	var errs []error
	for _, suffix := range feedstage.ProbeFiles() {
		errs = append(errs, removeIfExists(c.path(suffix)))
	}
	return errors.Join(errs...)
}

// dropStaleValidators removes the validators of the saved download when it came from another source than source: the next check then
// asks the new address for its list, where one older than the copy would be "not modified" (issue #5692). Without a record nobody knows
// whose they are: they go too, and from then on the download counts as source's, so that a later change of the source is seen (issue
// #5909).
func dropStaleValidators(c candidate, source string) error {
	recorded, err := readRecord(c.path(feedstage.CopySource))
	if source == "" || err == nil && recorded == source {
		return nil
	}
	for _, suffix := range feedfetch.ValidatorSuffixes() {
		if err := removeIfExists(c.path(suffix)); err != nil {
			return err
		}
	}
	if err == nil || !present(c.path(".orig")) {
		return nil
	}
	return writeWhole(c.path(feedstage.CopySource), source)
}

// readRecord reads a small regular file without following a link or waiting on a FIFO.
func readRecord(path string) (string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", errors.New("record is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 128))
	return string(data), err
}

// writeWhole writes path whole: a temporary beside it, renamed over it.
func writeWhole(path, content string) error {
	part := path + ".part"
	file, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	_, err = io.WriteString(file, content)
	if err = errors.Join(err, file.Close()); err == nil {
		err = os.Rename(part, path)
	}
	if err != nil {
		os.Remove(part)
	}
	return err
}

func present(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func regularExists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func text(m map[string]any, key string) string {
	value, _ := m[key].(string)
	return value
}

// number is an int field as Store.GetClear answers it: an int64.
func number(m map[string]any, key string) int {
	value, _ := m[key].(int64)
	return int(value)
}

func list(m map[string]any, key string) []map[string]any {
	values, _ := m[key].([]any)
	out := make([]map[string]any, 0, len(values))
	for _, value := range values {
		if row, ok := value.(map[string]any); ok {
			out = append(out, row)
		}
	}
	return out
}
