package update

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The tests that have their feeds in the groups, as earlier versions stored them, run on what the upgrade makes of those settings (converted).
// They go on naming a feed as before, by its type and header: the fixture gives an Update the IDs of those names, and gives the names back for
// the IDs of its answers. A test whose settings have shared feeds names the IDs itself.

// earlierIDs is, by the ID of a list that converted made, the one that earlier versions had for it.
var earlierIDs sync.Map

func named(id, earlier string) { earlierIDs.Store(id, earlier) }

// byName reports whether fx names its feeds as earlier versions did.
func (fx *loopFixture) byName() bool { _, shared := fx.settings["feeds/ipv4"]["feeds"]; return !shared }

// earlier is id as earlier versions had it, or as it is.
func (fx *loopFixture) earlier(id string) string {
	if fx.byName() {
		if name, ok := earlierIDs.Load(id); ok {
			return name.(string)
		}
	}
	return id
}

// now is the ID that an Update has for the one of an earlier version.
func (fx *loopFixture) now(earlier string) string {
	id := earlier
	if fx.byName() {
		earlierIDs.Range(func(k, v any) bool {
			if v == earlier {
				id = k.(string)
			}
			return v != earlier
		})
	}
	return id
}

// asked is req with the IDs of its feeds.
func (fx *loopFixture) asked(req Request) Request {
	feeds := req.Feeds
	req.Feeds = nil
	for _, id := range feeds {
		req.Feeds = append(req.Feeds, fx.now(id))
	}
	return req
}

// renamed is res with the names of its feeds.
func (fx *loopFixture) renamed(res Result) Result {
	outcomes := res.Outcomes
	if outcomes != nil {
		res.Outcomes = map[string]string{}
	}
	for id, outcome := range outcomes {
		res.Outcomes[fx.earlier(id)] = outcome
	}
	for i, id := range res.Checked {
		res.Checked[i] = fx.earlier(id)
	}
	return res
}

// failures are the open ones.
func (fx *loopFixture) failures() ([]Failure, error) {
	open, err := ReadFailures(fx.state)
	for i, f := range open {
		if kind, id, ok := strings.Cut(f.Resource, "/"); ok {
			open[i].Resource = kind + "/" + fx.earlier(id)
		}
	}
	return open, err
}

// record is the state between two Updates.
func (fx *loopFixture) record() updaterState {
	st := readUpdaterState(fx.state)
	for i, stem := range st.PendingFeeds {
		for _, id := range []string{"ipv4:" + stem, "ipv6:" + strings.TrimSuffix(stem, "-v6"), "dnsbl:" + stem} {
			if name := fx.earlier(id); name != id {
				st.PendingFeeds[i] = name
			}
		}
	}
	failed := st.Failures
	st.Failures = map[string]int{}
	for id, n := range failed {
		st.Failures[fx.earlier(id)] = n
	}
	return st
}

// file is the file of the folder dir that an earlier version named name after its list, such as A_v4.orig.
func (fx *loopFixture) file(dir, name string) string {
	header, suffix, _ := strings.Cut(name, ".")
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(fx.db, dir)
	}
	if !fx.byName() {
		return filepath.Join(dir, name)
	}
	stem := feedID("dnsbl", header)
	if v4, ok := strings.CutSuffix(header, "_v4"); ok {
		stem = feedID("ipv4", v4)
	} else if v6, ok := strings.CutSuffix(header, "_v6"); ok {
		stem = feedID("ipv6", v6) + "-v6"
	}
	return filepath.Join(dir, stem+"."+suffix)
}

// GIVEN settings as earlier versions stored them
// THEN the names of the fixture and the IDs of the converted settings are those of the same feeds.
func TestTheFixtureNamesTheFeedsItConverted(t *testing.T) {
	fx := &loopFixture{db: "/db", settings: map[string]map[string]any{"feeds/ipv4": {"groups": []any{map[string]any{"name": "G",
		"feeds": []any{map[string]any{"header": "A"}}, "customList": "1.1.1.1"}}}}}
	converted(t, fx.settings)
	for _, name := range []string{"ipv4:A_v4", "custom:ipv4:G"} {
		if id := fx.now(name); id == name || fx.earlier(id) != name {
			t.Errorf("%s has the ID %s, whose name is %s", name, id, fx.earlier(id))
		}
	}
	if got, want := fx.file("original", "A_v4.parsed.ip"), "/db/original/"+feedID("ipv4", "A")+".parsed.ip"; got != want {
		t.Errorf("the file is %s, want %s", got, want)
	}
}
