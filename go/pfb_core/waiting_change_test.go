package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// waitingCore is a Core over a settings file with two groups: Abuse, whose feed Good is not due, and Other, whose feed Due is.
type waitingCore struct {
	t            *testing.T
	c            *runningCore
	apply        *fakeUpdate
	quarter      func(*runningCore) string
	start        func() *runningCore
	place        func(token string) // writes the settings with token
	feed         func(name, path string) map[string]any
	good, due    map[string]any // the feeds
	added        []any          // the feeds beside them
	abuse, other map[string]any // the groups
	ingest       map[string]any
	mu           sync.Mutex
	asked        []string          // the paths requested
	gone         bool              // Due's server answers 404
	source       map[string]string // what the server answers, by path; 404 for a path without an answer
}

// newWaitingCore is one whose lists an Update made with the settings that before leaves, Due's too if its server answered then. It is stopped:
// save starts it.
func newWaitingCore(t *testing.T, answered bool, before func(w *waitingCore)) *waitingCore {
	t.Helper()
	w := &waitingCore{t: t, gone: !answered, ingest: map[string]any{"feedHostFilter": false, "suppression": true}}
	w.source = map[string]string{"/good": "93.184.216.0/22\n", "/new": "93.184.230.1\n", "/due": "93.184.248.0/22\n"}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.asked = append(w.asked, r.URL.Path)
		body, ok := w.source[r.URL.Path]
		if !ok || w.gone && r.URL.Path == "/due" {
			http.NotFound(rw, r)
			return
		}
		_, _ = rw.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	w.feed = func(name, path string) map[string]any {
		return map[string]any{"id": feedID(name), "name": name, "updateFrequency": "01hour", "url": srv.URL + path}
	}
	group := func(name, feed string) map[string]any {
		return map[string]any{"name": name, "action": "Deny_Inbound", "listClass": "deny", "entries": []any{map[string]any{"ref": feedID(feed)}}}
	}
	w.good, w.due = w.feed("Good", "/good"), w.feed("Due", "/due")
	w.abuse, w.other = group("Abuse", "Good"), group("Other", "Due")
	if before != nil {
		before(w)
	}
	doc := func(token string) string {
		return tokenDocument(t, `"`+token+`"`, map[string]any{"ingest": w.ingest, "schedule": map[string]any{"scheduledUpdates": true},
			"feeds/ipv4": map[string]any{"feeds": append([]any{w.good, w.due}, w.added...), "groups": []any{w.abuse, w.other}}})
	}
	apply, file, start, quarter := tokenCore(t, doc("tok-A"))
	w.apply, w.start, w.quarter = apply, start, quarter
	w.place = func(token string) { replaceFile(t, file, doc(token), 0o600) }
	w.c = start()
	wantJSON(t, w.c.post("StartUpdate", `{"requestId":"base","trigger":"manual","scope":"both"}`), http.StatusOK, `{}`)
	if end := w.c.waitFinished("manual"); fileWaits(t, w.c) {
		t.Fatalf("before: the change of the first file still waits\n%s", end.Log)
	}
	w.c.stop()
	done := `{"last_completed_occurrence":4102444800,"completion_outcome":"success"}`
	if err := os.WriteFile(filepath.Join(w.c.state, "schedule_state.json"),
		[]byte(`{"schema":1,"items":{"ipv4:`+feedID("Good")+`":`+done+`,"ipv4:`+feedID("New")+`":`+done+
			`,"ipv4:`+feedID("Due")+`":{"last_completed_occurrence":1,"completion_outcome":"success"},"extra:dcc":`+done+`,"extra:bl":`+done+`}}`),
		0o600); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.gone = true
	w.mu.Unlock()
	return w
}

// add has Abuse use feed too.
func (w *waitingCore) add(feed map[string]any) {
	w.added = append(w.added, feed)
	w.abuse["entries"] = append(w.abuse["entries"].([]any), map[string]any{"ref": feed["id"]})
}

// typed is the Custom Source of a typed address.
func typed() map[string]any {
	return map[string]any{"id": feedID("Typed"), "name": "Typed", "typed": true, "text": "93.184.240.1"}
}

// save saves a change, which then waits.
func (w *waitingCore) save(change func(w *waitingCore)) {
	w.t.Helper()
	change(w)
	w.place("tok-B")
	w.c = w.start()
	if !fileWaits(w.t, w.c) {
		w.t.Fatal("before: the saved change does not wait")
	}
}

// tick runs one quarter hour to the end of the one Update that it starts: a scheduled one that asks for Due alone and runs the apply once. It
// answers the paths requested.
func (w *waitingCore) tick() []string {
	w.t.Helper()
	w.mu.Lock()
	w.asked = nil
	w.mu.Unlock()
	runs := w.apply.runs()
	if got := w.quarter(w.c); got != "scheduled" {
		w.t.Fatalf("the quarter hour started %q, want a scheduled Update", got)
	}
	w.c.waitFinished("scheduled")
	var req struct{ Feeds []string }
	if err := json.Unmarshal(workerMembers(w.t, w.c, "update.log.request")["request"], &req); err != nil {
		w.t.Fatal(err)
	}
	if !slices.Equal(req.Feeds, []string{"ipv4:" + feedID("Due")}) {
		w.t.Errorf("the Update was asked for %q, want Due alone", req.Feeds)
	}
	if got := w.apply.runs() - runs; got != 1 {
		w.t.Errorf("the quarter hour ran the apply %d times, want once", got)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	slices.Sort(w.asked)
	return slices.Compact(w.asked)
}

// ipSet are the members of the IPv4 set of group in the store of c's last Update, none when it has no such set.
func (w *waitingCore) ipSet(group string) string {
	w.t.Helper()
	store, id := resources.Open(w.loopDir("resourceDir")), "ip-set/"+group+"/ipv4"
	reply, err := store.Get(id, nil)
	if errors.Is(err, resources.ErrNotFound) {
		return ""
	}
	if err != nil {
		w.t.Fatal(err)
	}
	f, _, err := store.Body(id, reply.Generation, resources.PartMembers, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		w.t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(b)), " ")
}

// loopDir is a folder that the last Update was given.
func (w *waitingCore) loopDir(name string) string {
	w.t.Helper()
	var loop map[string]any
	if err := json.Unmarshal(workerMembers(w.t, w.c, "update.log.request")["loop"], &loop); err != nil {
		w.t.Fatal(err)
	}
	dir, _ := loop[name].(string)
	return dir
}

// goodList is the published list of Good, which a parse replaces by another file; nil when there is none.
func (w *waitingCore) goodList() os.FileInfo {
	w.t.Helper()
	info, err := os.Stat(filepath.Join(w.loopDir("dbDir"), "original", feedID("Good")+".parsed.ip"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return info
}

// Issue #6095: a feed is due whose server does not answer, and a saved change waits.
//
// Scenario Outline: each kind of change that a scheduled Update used to leave waiting
//
//	Given a feed Good that is not due, and a feed Due that is, whose server answers no more, or never did
//	And a change saved since the last Update
//	When one quarter hour comes
//	Then it starts one Update, which asks for Due alone and runs the apply once
//	And the change is in the sets and waits no more, though Due failed
//	And no server is asked but Due's and that of a new feed, and Good is parsed again only when its own settings changed.
func TestTheUpdateOfADueFeedAppliesAWaitingChange(t *testing.T) {
	const good, due = "93.184.216.0/22", "93.184.248.0/22"
	for _, tc := range []struct {
		name           string
		before, change func(w *waitingCore)
		abuse, other   string   // the sets after it; other when Due has a list
		asked          []string // but Due's
		parsed         bool     // Good is parsed again
	}{
		{name: "a Custom Source", change: func(w *waitingCore) { w.add(typed()) }, abuse: good + " 93.184.240.1", other: due},
		{name: "a new feed", change: func(w *waitingCore) { w.add(w.feed("New", "/new")) },
			abuse: good + " 93.184.230.1", other: due, asked: []string{"/new"}},
		{name: "a CIDR limit", change: func(w *waitingCore) { w.abuse["suppressionCidr"] = 24 }, abuse: "93.184.216.0", other: due},
		{name: "Suppression", before: func(w *waitingCore) { w.ingest["suppression"], w.abuse["suppressionCidr"] = false, 24 },
			change: func(w *waitingCore) { w.ingest["suppression"] = true }, abuse: "93.184.216.0", other: due, parsed: true},
		{name: "a feed switched off in its group", change: func(w *waitingCore) { w.abuse["entries"].([]any)[0].(map[string]any)["enabled"] = false },
			other: due},
		{name: "the CIDR limit of Due itself", change: func(w *waitingCore) { w.other["suppressionCidr"] = 24 }, abuse: good, other: "93.184.248.0"},
	} {
		for what, answered := range map[string]bool{"Due has a list": true, "Due never had one": false} {
			t.Run(tc.name+", "+what, func(t *testing.T) {
				w := newWaitingCore(t, answered, tc.before)
				list := w.goodList()
				w.save(tc.change)
				other := tc.other
				if !answered {
					other = ""
				}
				asked := w.tick()
				if fileWaits(t, w.c) {
					t.Error("the change still waits")
				}
				if a, o := w.ipSet("Abuse"), w.ipSet("Other"); a != tc.abuse || o != other {
					t.Errorf("the sets are %q and %q, want %q and %q", a, o, tc.abuse, other)
				}
				if want := append([]string{"/due"}, tc.asked...); !slices.Equal(asked, want) {
					t.Errorf("the servers asked = %q, want %q", asked, want)
				}
				now := w.goodList()
				if list == nil || now == nil && tc.abuse != "" {
					t.Fatal("Good has no parsed list")
				}
				if now != nil && os.SameFile(list, now) == tc.parsed {
					t.Errorf("Good was parsed again: %v, want %v", !tc.parsed, tc.parsed)
				}
			})
		}
	}
}

// Scenario: the apply of that Update fails
//
//	When a quarter hour's Update cannot apply THEN the change still waits, and is not lost: the next quarter hour's one Update applies and settles it;
//	When a quarter hour comes after that THEN Due is asked again, and nothing waits.
func TestAChangeWhoseApplyFailedIsTriedAtTheNextQuarterHour(t *testing.T) {
	w := newWaitingCore(t, false, nil)
	w.save(func(w *waitingCore) { w.abuse["suppressionCidr"] = 24 })
	for _, step := range []struct {
		status int
		waits  bool
		asks   func() []string // the quarter hours after the first find Due failed, no longer due
	}{{1, true, w.tick}, {0, false, w.asksAt}, {0, false, w.asksAt}} {
		w.apply.exit(step.status)
		runs := w.apply.runs()
		if asked := step.asks(); !slices.Equal(asked, []string{"/due"}) {
			t.Errorf("the servers asked = %q, want Due's alone", asked)
		}
		if got := w.apply.runs() - runs; got != 1 {
			t.Errorf("the quarter hour ran the apply %d times, want once", got)
		}
		if fileWaits(t, w.c) != step.waits {
			t.Errorf("after an apply of exit status %d the change waits: %v, want %v", step.status, !step.waits, step.waits)
		}
	}
	if got := w.ipSet("Abuse"); got != "93.184.216.0" {
		t.Errorf("the set = %q, want the list with the new limit", got)
	}
}

// WHEN the due feed's server answers, as with feeds that cover every quarter hour between them THEN the one Update downloads it and settles the
// change.
func TestTheUpdateOfADueFeedThatAnswersAppliesAWaitingChange(t *testing.T) {
	w := newWaitingCore(t, false, nil)
	w.mu.Lock()
	w.gone = false
	w.mu.Unlock()
	w.save(func(w *waitingCore) { w.add(typed()) })
	w.tick()
	if abuse, other := w.ipSet("Abuse"), w.ipSet("Other"); fileWaits(t, w.c) || abuse != "93.184.216.0/22 93.184.240.1" || other != "93.184.248.0/22" {
		t.Errorf("waits %v, the sets are %q and %q", fileWaits(t, w.c), abuse, other)
	}
}
