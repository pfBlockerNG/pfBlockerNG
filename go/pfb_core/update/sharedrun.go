package update

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedplan"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

// loopSchema is the schema of the settings an Update reads: a test's seam for shared feeds, until Production has them (issue #6119).
var loopSchema = settings.Production

// loopLookup looks up the domain names of a Custom Source, a test's seam: nil is the system resolver.
var loopLookup func(ctx context.Context, network, host string) ([]netip.Addr, error)

// sharedLists is what an Update knows of shared feeds (issue #6119): nil in an updater whose settings have the feeds in their groups.
type sharedLists struct {
	set   feedset.Set
	stage *feedrun.Stage
	plan  feedplan.Plan
	moves []feedset.Move
	owes  bool // this Update recorded the apply that it owes until it has applied its lists
}

// readShared is the lists of the snapshot, nil when its feeds are in their groups.
func readShared(snap map[string]map[string]any, dbDir string) *sharedLists {
	if _, shared := snap["feeds/ipv4"]["feeds"]; !shared {
		return nil
	}
	return &sharedLists{set: feedset.Read(snap, dbDir)}
}

// scheduledOff reports whether no feed is downloaded by itself: an Extra starts an Update then too.
func scheduledOff(snap map[string]map[string]any) bool {
	return snap["schedule"]["scheduledUpdates"] == false || snap["ingest"]["scheduledWorkDisabled"] == true
}

// moveLists gives the files of each feed that has another ID than before the name they have by the one it has now, so that nothing is
// downloaded for the change: a feed on Hold keeps its copy. A feed that has its copy already keeps its files. The counts of today's failed
// downloads start anew.
func (u *updater) moveLists() error {
	// The folder of the IP lists; moveDNSBLOrig recovered the other. What cannot be recovered is reported once the work is planned.
	_ = feedrun.Recover(u.listFolders("ipv4")[0])
	for _, m := range u.shared.moves {
		for _, dir := range u.listFolders(m.Kind) {
			if err := takeFiles(dir, m.FromStem, m.ToStem, os.Rename); err != nil {
				return fmt.Errorf("the files of the feed %s could not be given its new name %s: %w", m.FromID, m.ToID, err)
			}
		}
	}
	return nil
}

// listFolders is the folder of the lists of kind, and that of their kept copies.
func (u *updater) listFolders(kind string) []string {
	return []string{u.loop.listDirs()[kind], filepath.Join(u.stateDir, KeptListsDir, map[bool]string{true: "dnsbl", false: "ip"}[kind == "dnsbl"])}
}

// startVariants has a new variant of a catalog feed start with the files of that feed, so that nothing is downloaded for the change. No later
// check replaces those of a variant that keeps its copy. So one that is never updated and has another address does not take them, and one with
// the address of its feed takes the saved copy alone, of which its own scripts make its lists. One on Hold with another address has the lists
// of its feed as they are: its scripts are made for that address.
func (u *updater) startVariants() error {
	s := u.shared
	for _, l := range slices.Concat(s.set.Lists, s.set.Held) { // the files of its feed may be gone by the time a group uses a held one
		folders := u.listFolders(l.Kind)
		// its saved copy says that it has all files, and its kept list that it had them before a restart; a list alone was cut off here
		if l.Base == "" || exists(filepath.Join(folders[0], l.Stem+".orig")) || exists(filepath.Join(folders[1], feedrun.ListFiles(l)[0])) {
			continue
		}
		base := *l
		base.Stem = l.Base
		another := s.stage.OfAnotherSource(&base)
		if l.Never && another {
			continue
		}
		link := func(from, to string) error {
			if l.Keeps() && !another && strings.HasPrefix(strings.TrimPrefix(filepath.Base(from), l.Base), ".parsed.") {
				return nil
			}
			return os.Link(from, to) // a copy: a run replaces files, and writes into none
		}
		if err := takeFiles(folders[0], l.Base, l.Stem, link); err != nil {
			return fmt.Errorf("the feed %s could not start with the files of the one it was made from: %w", l.ID(), err)
		}
	}
	return nil
}

// takeFiles has take give the files of the list from in dir to the list to, but for those that it has. The saved copy goes last, so that what
// was cut off is finished by the next Update.
func takeFiles(dir, from, to string, take func(from, to string) error) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) || err == nil && exists(filepath.Join(dir, to+".orig")) {
		return nil
	}
	if err != nil {
		return err
	}
	var suffixes []string
	for _, e := range entries {
		if suffix, ok := strings.CutPrefix(e.Name(), from+"."); ok && suffix != "orig" {
			suffixes = append(suffixes, suffix)
		}
	}
	for _, suffix := range append(suffixes, "orig") {
		old, now := filepath.Join(dir, from+"."+suffix), filepath.Join(dir, to+"."+suffix)
		if !exists(old) || exists(now) {
			continue
		}
		if err := take(old, now); err != nil {
			return err
		}
	}
	return nil
}

// moveFailures gives the open failures of each feed that moved the ID it has now, so that they are known since they began.
func (s *sharedLists) moveFailures(open []openWork) {
	for _, m := range s.moves {
		group, _ := strings.CutSuffix(m.FromStem, "_custom"+map[string]string{"ipv4": "_v4", "ipv6": "_v6"}[m.Kind])
		list := "custom:" + m.Kind + ":" + group // what an earlier version calls the Custom List of group
		for i := range open {
			for _, name := range []*string{&open[i].Work, &open[i].Resource} {
				if kind, id, _ := strings.Cut(*name, "/"); id == m.FromID || group != m.FromStem && id == list {
					*name = kind + "/" + m.ToID
				}
			}
		}
	}
}

// listDirs is the folder of the lists of each type.
func (l *Loop) listDirs() map[string]string {
	ip := filepath.Join(l.DBDir, "original")
	return map[string]string{"ipv4": ip, "ipv6": ip, "dnsbl": filepath.Join(l.DBDir, "dnsbl")}
}

// listStage is the stage that runs the lists, with what cfg says of the parse.
func (u *updater) listStage(fetcher *feedfetch.Fetcher, cfg feedstage.Config) *feedrun.Stage {
	s := &feedrun.Stage{Dirs: u.loop.listDirs(), ScriptDirs: u.loop.ScriptDirs, CountryDir: u.ccDir(), Fetcher: fetcher,
		Suppression: cfg.Suppression, DNSBLIP: cfg.DNSBLIP, ParseMode: cfg.ParseMode, ICANN: cfg.ICANN, RegexCap: cfg.RegexCap,
		ConverterScripts: cfg.ConverterScripts, Log: u.lineWriter(), Errors: u.errors, Transcript: u.sinks.Transcript,
		ParseErrors: map[string]io.Writer{"ipv4": u.ipParseLog, "ipv6": u.ipParseLog, "dnsbl": u.dnsblParseLog}}
	if u.service != nil {
		s.Redact = u.service.Redact
	}
	return s
}

// listsOwed is DownloadMissing with shared feeds.
func (l *Loop) listsOwed(s *sharedLists, snap map[string]map[string]any, state updaterState) bool {
	return feedplan.Owed(feedplan.Input{Trigger: "scheduled", Set: s.set, ScheduledOff: scheduledOff(snap), SkipFeed: num(snap["ingest"], "skipFeedLimit"), Failures: state.Failures, Unmade: state.Unmade,
		Stage: &feedrun.Stage{Dirs: l.listDirs(), CountryDir: l.ccDir(),
			Fetcher: &feedfetch.Fetcher{RsyncBin: l.RsyncBin, ASNCSV: filepath.Join(l.GeoIPDir, "asn.csv")}}})
}

// planLists is changeDetection with shared feeds. An Update that builds owes its apply from here on: one that is cut off, or whose apply
// is deferred or fails, is finished by the next Update that the quarter hours start.
func (u *updater) planLists(manifestMissing bool) error {
	s := u.shared
	in := feedplan.Input{Trigger: u.req.Trigger, Scope: u.scope(), Force: cmp.Or(u.req.Force, "none"), AllFeeds: u.req.Reach != "",
		Due: u.req.Feeds, Set: s.set, Stage: s.stage, Follow: u.state.ApplyOwed || PendingApply(u.stateDir, u.settings),
		Needed: u.extrasOut.Changed || manifestMissing, ScheduledOff: scheduledOff(u.snap), SkipFeed: num(u.snap["ingest"], "skipFeedLimit"), Failures: u.state.Failures, Unmade: u.state.Unmade}
	var err error
	if s.plan, err = feedplan.Build(in); err != nil {
		return err
	}
	line := Result{Outcomes: map[string]string{}}
	maps.Copy(line.Outcomes, s.plan.Settled)
	names := map[*feedset.List]feedrun.Job{}
	for _, item := range s.plan.Items {
		if item.List.Names {
			names[item.List] = item.Job
		}
	}
	s.stage.LookUp(context.Background(), names)
	if s.plan.Run && (in.Trigger == "scheduled" || in.Trigger == "retry") && !in.Follow {
		u.namesUnchanged(&line)
		s.plan.Run = in.Needed || len(s.plan.Items) > 0
	}
	u.plan = worklist.Plan{Decision: worklist.Nothing}
	if s.plan.Run {
		u.plan.Decision = worklist.Now
		u.supersede()
		if !u.state.ApplyOwed {
			u.state.ApplyOwed, s.owes = true, true
		}
	}
	for _, stem := range u.pending { // no apply had them yet
		u.changed[stem] = true
	}
	if err := u.saveState(); err != nil {
		return err
	}
	for _, l := range s.plan.Refused {
		u.refusedListScripts(l)
	}
	for _, l := range s.plan.Stopped {
		issue := apply.Issue{Resource: u.listResource(l), Stage: "download", Code: "feed_folder_unrecoverable", Message: "the feed is not run this Update"}
		u.issues = append(u.issues, issue)
		u.did("feed/"+l.ID(), listFailure(s.set, l, issue))
	}
	if len(line.Outcomes) > 0 {
		if err := u.outcome(line); err != nil {
			return err
		}
	}
	if !u.building() {
		u.sinks.Line(false, "Core Updater: nothing is due\n")
	}
	return nil
}

// namesUnchanged takes the Custom Sources that are due out of the plan whose domain names still have the addresses of their saved copy: they
// need no Update (issue #6130). One with a script does: a script runs whenever its source is asked. line is given what the schedule is told of
// them.
func (u *updater) namesUnchanged(line *Result) {
	s := u.shared
	s.plan.Items = slices.DeleteFunc(s.plan.Items, func(item feedplan.Item) bool {
		l := item.List
		if !item.Due || l.Origin != feedset.Typed || l.PreScript != "" || l.PostScript != "" || !s.stage.Complete(l) || s.stage.SettingsChanged(l) {
			return false
		}
		changed, failed := s.stage.NamesChanged(context.Background(), l)
		if changed {
			return false
		}
		r := feedrun.Result{Outcome: feedrun.Unchanged, Answered: len(failed) == 0, FailedNames: failed}
		u.ranList(item, r, line)
		return true
	})
}

// ownData reports whether l is made of data that Core has: it has no source to ask.
func ownData(l *feedset.List) bool { return l.Origin != feedset.Download && l.Origin != feedset.Typed }

// runLists is runFeeds with shared feeds.
func (u *updater) runLists(kinds ...string) error {
	s := u.shared
	for _, item := range s.plan.Items {
		l := item.List
		if !slices.Contains(kinds, l.Kind) {
			continue
		}
		u.refusedListScripts(l)
		r := s.stage.Run(context.Background(), l, item.Job)
		if (r.Outcome == feedrun.Changed || r.Outcome == feedrun.Reparsed || r.Followed) && !u.changed[l.Stem] {
			u.changed[l.Stem] = true
			if err := u.pendingAfter(append(u.state.PendingFeeds, l.Stem)); err != nil {
				return err
			}
		}
		line := Result{Outcomes: map[string]string{}}
		u.ranList(item, r, &line)
		if len(line.Outcomes) > 0 || line.Checked != nil {
			if err := u.outcome(line); err != nil {
				return err
			}
		}
		id := l.ID()
		if l.Origin == feedset.Download && r.Outcome == feedrun.Failed && r.Stage == "fetch" && !slices.Contains([]string{"cancelled", "baseline_unavailable", "run_folder_failed"}, r.Reason) {
			if err := u.countFailure(id); err != nil {
				return err
			}
		} else if r.Reason != "cancelled" {
			try := s.stage.Try(l)
			was := slices.Contains(u.state.Unmade, try)
			unmade := (r.Outcome == feedrun.Failed || r.Outcome == feedrun.Empty) && (!s.stage.HasCopy(l) || s.stage.Stale(l))
			if unmade != was {
				u.state.Unmade = slices.DeleteFunc(u.state.Unmade, func(tried string) bool { before, _, _ := strings.Cut(tried, " "); return before == id })
				if unmade {
					u.state.Unmade = append(u.state.Unmade, try)
				}
				if err := u.saveState(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ranList records what the run of item, whose result is r, left open and its issue, and gives line what the schedule is told of it.
func (u *updater) ranList(item feedplan.Item, r feedrun.Result, line *Result) {
	l := item.List
	if issue := u.listIssue(l, r); issue != nil {
		u.issues = append(u.issues, *issue)
		u.didList(item, r, []Failure{listFailure(u.shared.set, l, *issue)})
	} else {
		u.didList(item, r, nil)
	}
	if r.Followed { // the copy that Core has was parsed too, and nothing failed on it
		u.did("reload/" + l.ID())
	}
	if outcome := item.Outcome(r); outcome != "" {
		line.Outcomes[l.ID()] = outcome
	}
	if r.Answered && !ownData(l) {
		line.Checked = append(line.Checked, l.ID())
	}
}

// listIssue is the issue of the run of l whose result is r, nil for none.
func (u *updater) listIssue(l *feedset.List, r feedrun.Result) *apply.Issue {
	issue := &apply.Issue{Resource: u.listResource(l), Code: r.Reason, Message: r.Detail,
		Stage: cmp.Or(map[string]string{"script": "script", "post-script": "script", "parse": "parse", "normalize": "parse", "publish": "parse"}[r.Stage], "download")}
	switch {
	case r.Outcome != feedrun.Failed && len(r.FailedNames) == 0:
		return nil
	case len(r.FailedNames) > 0 && (r.Outcome != feedrun.Failed || r.Stage == "names"):
		issue.Code = cmp.Or(r.Reason, "whois_partial")
		issue.Message = "no answer for " + strings.Join(r.FailedNames, ", ") + ": the last addresses, if any, stay"
	case r.Reason == "credential_missing" && l.Missing != nil:
		issue.Message = missingCredential(l.Credential, l.Missing)
		issue.Credential = apply.MissingCredential{Set: l.Credential, Fields: l.Missing}
	case issue.Message == "":
		outcome := "its last list stays"
		if r.Followed {
			outcome = "its saved download was processed again with the changed settings"
		}
		issue.Message = "the feed failed at its " + r.Stage + " stage; " + outcome + refusedAccess(l.Credential, r.Reason)
	}
	switch r.Reason {
	case "no_usable_entry":
		issue.Params = map[string]any{"lines": r.UnreadLines, "skipped": r.SchemeSkipped}
	case "converter_script_needed":
		issue.Params = map[string]any{"kind": r.NotPlainText}
	}
	return issue
}

// didList records the run of item, whose result is r and whose failures are found, as didFeed does: what was asked of the source is one work,
// and what was made of the copy that Core has another.
func (u *updater) didList(item feedplan.Item, r feedrun.Result, found []Failure) {
	id := item.List.ID()
	if r.Outcome == feedrun.Held {
		return
	}
	if item.Job.Ask != feedrun.Saved || r.SourceChanged || len(r.FailedNames) > 0 {
		if len(found) > 0 && found[0].Stage == "download" && !r.SourceChanged { // the run ended before its script and its parse
			u.checked(id, found...)
			return
		}
		var download []Failure
		if r.SourceChanged && !r.SameCopy || len(r.FailedNames) > 0 {
			download, found = found, nil
		}
		u.did("feed/"+id, download...)
	}
	u.did("reload/"+id, found...)
}

// refusedListScripts is noteRefusedScripts with shared feeds: one issue for each list, slot and script.
func (u *updater) refusedListScripts(l *feedset.List) {
	work := "scripts/" + l.ID()
	u.did(work)
	for _, slot := range u.shared.stage.RefusedListScripts(l) {
		name, outcome := l.PreScript, "the list is not updated and its last one stays"
		if slot == "post" {
			name, outcome = l.PostScript, "it was skipped"
		}
		issue := apply.Issue{Resource: u.listResource(l), Stage: "script", Code: "list_script_refused",
			Message: fmt.Sprintf("[ %s ] %s-script '%s' is not a list script of this group type and slot, or its file no longer exists; %s", l.Name, slot, name, outcome)}
		failure := listFailure(u.shared.set, l, issue)
		failure.Params = map[string]any{"slot": slot, "script": name}
		u.did(work, failure)
		u.issues = append(u.issues, issue)
	}
}

// usedBy are the names of the groups that use l.
func usedBy(set feedset.Set, l *feedset.List) []string {
	var names []string
	for _, g := range set.Groups {
		if slices.ContainsFunc(g.Uses, func(u feedset.Use) bool { return u.List == l }) {
			names = append(names, g.Name)
		}
	}
	return names
}

// listResource is what an issue of l names: the set of an IP list's first group, whose table the notices name, else the list.
func (u *updater) listResource(l *feedset.List) string {
	if groups := usedBy(u.shared.set, l); l.Kind != "dnsbl" && len(groups) > 0 {
		if id, ok := apply.SetID(groups[0], l.Kind); ok {
			return id
		}
	}
	return "feed/" + l.ID()
}

// listFailure is issue as the list's own.
func listFailure(set feedset.Set, l *feedset.List, issue apply.Issue) Failure {
	f := feedFailure(feedstage.Feed{ID: l.ID(), Kind: l.Kind, Name: l.Name, Group: strings.Join(usedBy(set, l), ", ")}, issue)
	f.Feed = l.Name // a feed's own name may end as a family's lists do
	if l.Origin == feedset.Category {
		f.Provider, _, _ = strings.Cut(l.Ref, "/")
	}
	return f
}

// find is the list that resource, "feed/<type>:<id or name>", names, or nil.
func (s *sharedLists) find(resource string) *feedset.List {
	id, feed := strings.CutPrefix(resource, "feed/")
	i := slices.IndexFunc(s.set.Lists, func(l *feedset.List) bool { return feed && (l.ID() == id || l.Kind+":"+l.Name == id) })
	if i < 0 {
		return nil
	}
	return s.set.Lists[i]
}

// summary are the lists of the closing report's Last Updated List Summaries: the IP ones, or the DNSBL ones.
func (s *sharedLists) summary(dnsbl bool) []summaryFeed {
	var out []summaryFeed
	for _, l := range s.set.Lists {
		if (l.Kind == "dnsbl") != dnsbl {
			continue
		}
		name := l.Name
		if !dnsbl {
			name += "_" + short(l.Kind)
		}
		out = append(out, summaryFeed{name, l.Stem})
	}
	return out
}
