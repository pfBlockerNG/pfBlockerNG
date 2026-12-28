// Package feedplan decides which lists of the shared feeds (issue #6119) an Update gets, and what it asks the source of each. It keeps no
// state of its own: what is owed can be told from the files of a list, so that an Update that was cut off is made up for by the next one.
package feedplan

import (
	"fmt"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// The outcomes that the schedule takes of a feed that was due.
const (
	Done    = "success"
	Settled = "retry-cap-reached" // it is not due again before its next time, but the last check's time stands
)

// Input is what a plan is made of.
type Input struct {
	Trigger, Scope, Force string   // the Update's request (update.Request): scope and force are a manual one's
	AllFeeds              bool     // a forced download takes the feeds that keep their list too: those on Hold and those that are never updated
	Due                   []string // the lists that a scheduled or a retry Update names, by feedset.List.ID
	Set                   feedset.Set
	Stage                 *feedrun.Stage

	Follow       bool // a saved change waits, or an apply is owed: a scheduled Update does what an apply does too (issue #6095)
	Needed       bool // something else than a list needs the Update, such as an Extra with new data
	ScheduledOff bool // scheduled updates or scheduled work are off

	SkipFeed int            // the limit of failed downloads a day, 0 for none
	Failures map[string]int // the failed downloads of each list today, by its ID
	Unmade   []string       // the lists that have no saved copy after an Update of today tried them (issue #6116), by feedrun.Stage.Try
}

// Item is one list to run, and how.
type Item struct {
	List *feedset.List
	Job  feedrun.Job
	Due  bool // the schedule waits for it: Outcome
}

// Plan is what an Update does with the lists, in the order of the settings.
type Plan struct {
	Run     bool // false: a scheduled or a retry Update that has nothing to do
	Items   []Item
	Settled map[string]string // the outcome of each list that is due and is not asked
	Stopped []*feedset.List   // lists of a folder that could not be recovered, of which nothing is read
	Refused []*feedset.List   // of the lists that an apply does not run, those with a list script that cannot run
}

type builder struct {
	Input
	scheduled bool
	follow    bool // the lists follow the settings
}

func newBuilder(in Input) builder {
	scheduled := in.Trigger == "scheduled" || in.Trigger == "retry"
	return builder{Input: in, scheduled: scheduled, follow: !scheduled || in.Follow}
}

// Build decides the work of one Update. It recovers the folders of the lists first, and writes nothing else.
func Build(in Input) (Plan, error) {
	b := newBuilder(in)
	switch {
	case !slices.Contains([]string{"scheduled", "retry", "apply", "manual"}, in.Trigger):
		return Plan{}, fmt.Errorf("trigger %q is no Update trigger", in.Trigger)
	case in.Trigger == "manual" && !slices.Contains([]string{"ip", "dnsbl", "both"}, in.Scope):
		return Plan{}, fmt.Errorf("scope %q is no Update scope", in.Scope)
	case in.Trigger == "manual" && !slices.Contains([]string{"none", "parse", "download", "both"}, in.Force):
		return Plan{}, fmt.Errorf("force %q is no Update force", in.Force)
	}
	plan := Plan{Run: b.follow || in.Needed || len(in.Due) > 0, Settled: map[string]string{}}
	recovered := map[string]error{}
	for _, l := range in.Set.Lists {
		if in.Trigger == "manual" && in.Scope != "both" && (in.Scope == "dnsbl") != (l.Kind == "dnsbl") {
			continue
		}
		dir := in.Stage.Dirs[l.Kind]
		if _, done := recovered[dir]; !done {
			recovered[dir] = feedrun.Recover(dir)
		}
		if recovered[dir] != nil {
			plan.Stopped = append(plan.Stopped, l)
			continue
		}
		if in.Stage.NoData(l) {
			continue
		}
		due := b.scheduled && slices.Contains(in.Due, l.ID())
		job, runs := b.job(l, due)
		switch {
		case runs:
			plan.Items = append(plan.Items, Item{List: l, Job: job, Due: due})
		case b.follow && in.Trigger != "manual" && len(in.Stage.RefusedListScripts(l)) > 0:
			plan.Refused = append(plan.Refused, l)
		}
		if due && (!runs || job.Ask == feedrun.Saved) {
			plan.Settled[l.ID()] = Settled
			if l.Keeps() && in.Stage.HasCopy(l) {
				plan.Settled[l.ID()] = Done
			}
			if runs {
				plan.Items[len(plan.Items)-1].Due = false
			}
		}
		plan.Run = plan.Run || b.scheduled && b.owed(l)
	}
	if !plan.Run {
		return Plan{}, nil
	}
	return plan, nil
}

// Owed reports whether a scheduled Update has a list to run though none is due: one whose saved copy is missing (issue #6116), whose last
// download failed, or whose country, AS number or category has new data. It writes nothing.
func Owed(in Input) bool {
	return slices.ContainsFunc(in.Set.Lists, newBuilder(in).owed)
}

// capped reports whether the downloads of l failed as often today as the limit allows; only a manual Update asks its source then.
func (b builder) capped(l *feedset.List) bool {
	return b.Trigger != "manual" && l.Origin == feedset.Download && b.SkipFeed > 0 && b.Failures[l.ID()] >= b.SkipFeed
}

// owed is Owed for one list.
func (b builder) owed(l *feedset.List) bool {
	copied, tried := b.Stage.HasCopy(l), slices.Contains(b.Unmade, b.Stage.Try(l))
	switch l.Origin {
	case feedset.Typed:
		return !copied && !tried && !(b.ScheduledOff && l.Names)
	case feedset.Download:
		_, refused := b.Stage.Request(l)
		return !b.ScheduledOff && refused == "" && !b.capped(l) && !(copied && l.Keeps()) && (!copied && !tried || b.Stage.ToRetry(l))
	}
	return b.Stage.Stale(l) && !tried
}

// job is what the Update asks of l, and whether it runs it at all. A run follows a changed setting whatever its source answers.
func (b builder) job(l *feedset.List, due bool) (job feedrun.Job, runs bool) {
	s := b.Stage
	copied := s.HasCopy(l)
	kept := l.Keeps() && copied
	// The last download that the limit allows leaves no retry.
	job.NoRetry = b.SkipFeed > 0 && b.Failures[l.ID()]+1 >= b.SkipFeed
	tried := b.scheduled && slices.Contains(b.Unmade, b.Stage.Try(l))
	outdated := copied && (!s.Published(l) || s.SettingsChanged(l))
	if b.Trigger == "manual" && b.Force != "none" {
		job.Parse = b.Force != "download"
		switch {
		case b.Force != "parse" && (!kept || b.AllFeeds):
			job.Ask, job.NoRetry = feedrun.Anew, job.NoRetry || kept
		case !copied, l.Origin == feedset.Country && !kept && s.Stale(l): // lookups use the new data already (issue #291); a category waits (issue #5554)
			job.Ask = feedrun.Check
		}
		return job, job.Parse || job.Ask != feedrun.Saved || outdated
	}
	switch {
	case kept || b.capped(l):
		return job, b.follow && outdated
	case due, b.scheduled && b.owed(l),
		b.follow && l.Origin != feedset.Typed && (!s.Complete(l) || s.Stale(l)) && !tried,
		b.Trigger == "manual" && s.ToRetry(l):
		job.Ask = feedrun.Check
		return job, true
	}
	return job, b.follow && (l.Origin == feedset.Typed || outdated)
}

// Outcome is what the schedule is told of an item that was due, once its run gave r: "" when it stays due, as its source could not be asked.
func (i Item) Outcome(r feedrun.Result) string {
	switch {
	case !i.Due || r.Reason == "cancelled" || r.Stage == "probe":
		return ""
	case r.Answered:
		return Done
	}
	return Settled
}
