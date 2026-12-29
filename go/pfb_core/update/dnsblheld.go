package update

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// checkRAM is the RAM gate of the snapshot's build: a test's seam.
var checkRAM = decider.CheckRAM

// waitingFeed is a DNSBL feed whose new list does not fit in RAM.
type waitingFeed struct {
	name  string
	last  []string // the rows it keeps: its body in the store; none when it has none
	grown uint64   // what the RAM gate charges for the new list, less what it charges for last
}

// fitRAM has set hold what fits in the RAM of the box (issue #6032). When the new lists do not fit, the feed that grew the most since the last
// publication waits, then the next, until the rest fits: it keeps its last list, or is left out when it has none. A Custom Source waits for
// nothing. When the last lists do not fit either, set still gets them, so that the store never takes a list too large as the last one, and
// refused is why the snapshot cannot be built. dropped gets, by resource, the rows it took out of set as the store cannot hold them.
func (s DNSBLSet) fitRAM(settings map[string]map[string]any, set *dnsbl.Set, dropped map[string]int) (waiting []waitingFeed, refused error) {
	lists := map[string][]string{} // what Publish makes of the feeds: one body for each name
	for _, f := range set.Feeds {
		if rows, ok := lists[f.Name]; ok {
			lists[f.Name] = append(slices.Clip(rows), f.Rows...)
		} else if dnsbl.ValidName(f.Name) {
			lists[f.Name] = f.Rows
		}
	}
	check := func(waiting []waitingFeed) error {
		whole, use := *set, maps.Clone(lists)
		for _, w := range waiting {
			use[w.name] = w.last
		}
		whole.Feeds = slices.Clone(set.Feeds)
		for i := range whole.Feeds {
			whole.Feeds[i].Rows = use[whole.Feeds[i].Name]
		}
		base, policies, _ := s.policyLayers(settings, whole)
		if err := checkRAM(base, settings["dns"], settings["policy/dnsbl"], policies); errors.Is(err, decider.ErrRAM) {
			return err
		}
		return nil // any other error is the snapshot's to report
	}
	if check(nil) == nil {
		return nil, nil
	}
	members := func(id string, rows []string) []string { // what the publication keeps of them, which the RAM gate then charges
		kept, n := dnsbl.Members(rows)
		dropped[id] += n
		return kept
	}
	set.Top1m = members(dnsbl.Top1mID, set.Top1m)
	var grown []waitingFeed
	for name, rows := range lists {
		lists[name] = members(dnsbl.FeedPrefix+name, rows)
		var uses []dnsbl.Feed
		for _, f := range set.Feeds {
			if f.Name == name {
				uses = append(uses, f)
			}
		}
		if slices.ContainsFunc(uses, func(f dnsbl.Feed) bool { return f.Provenance == "user" }) {
			continue
		}
		charged := func(rows []string) uint64 {
			for i := range uses {
				uses[i].Rows = rows
			}
			return decider.ChargedBytes(uses, settingBool(settings["dns"], "regexCap"))
		}
		last := s.published(name)
		if now, was := charged(lists[name]), charged(last); now > was {
			grown = append(grown, waitingFeed{name, last, now - was})
		}
	}
	slices.SortFunc(grown, func(a, b waitingFeed) int {
		return cmp.Or(cmp.Compare(b.grown, a.grown), strings.Compare(a.name, b.name))
	})
	n := sort.Search(len(grown), func(n int) bool { return check(grown[:n]) == nil })
	waiting = grown[:n]
	if n == len(grown) {
		refused = check(grown)
	}
	leftOut := map[string]bool{}
	for _, w := range waiting {
		lists[w.name], leftOut[w.name] = w.last, len(w.last) == 0
	}
	set.Feeds = slices.DeleteFunc(set.Feeds, func(f dnsbl.Feed) bool { return leftOut[f.Name] })
	for i, f := range set.Feeds {
		set.Feeds[i].Rows = lists[f.Name]
		delete(lists, f.Name) // one body: the first use gives its rows
	}
	slices.SortFunc(waiting, func(a, b waitingFeed) int { return strings.Compare(a.name, b.name) })
	return waiting, refused
}

// published is the rows of the feed name that the store holds; none when it has no body, or one that cannot be read, which the publication replaces.
func (s DNSBLSet) published(name string) []string {
	_, file, err := s.Store.CurrentMembers(dnsbl.FeedPrefix + name)
	if err != nil {
		return nil
	}
	defer file.Close()
	body, err := io.ReadAll(file)
	if err != nil || len(body) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
}

// waitingIssues logs each feed that waits, and is an issue for each.
func (s DNSBLSet) waitingIssues(waiting []waitingFeed) []apply.Issue {
	var issues []apply.Issue
	for _, w := range waiting {
		message := "its new list does not fit in RAM with the others: its last list stays in use until it does"
		if len(w.last) == 0 {
			message = "its list does not fit in RAM with the others: it is left out until it does"
		}
		fmt.Fprintf(cmp.Or(s.Log, io.Discard), "\n[ DNSBL ] %s: %s\n", w.name, message)
		issues = append(issues, apply.Issue{Resource: "feed/dnsbl:" + w.name, Stage: "apply", Code: "feed_waits_for_ram", Message: message})
	}
	return issues
}
