package update

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Scenario: the worker is killed during the apply that follows a changed parse setting (issue #5909)
//
//	Given a first Update that applied everything, a new source of ipv4:E2E1A_v4 since, and a changed CIDR limit of its group
//	When the worker of the apply is killed at a stage boundary
//	Then an apply is owed from the change detection until the settle, so the scheduler asks for the next one;
//	When the next apply runs
//	Then the store serves what one uninterrupted apply publishes, no source was asked, and nothing is owed or pending.
func TestAKilledApplyOfAChangedSettingIsFollowedByTheNext(t *testing.T) {
	c := e2eCaseNamed(t, "both_first_run_then_unchanged_then_changed")
	const first, apply = 0, 1
	c.Serve = maps.Clone(c.Serve)
	c.Serve["e2e1_v4a"] = e2eBody{Text: "93.184.216.0/22\n93.184.220.1\n", Etag: `"a1"`}
	c.Serve["e2e1_v4b"] = e2eBody{Text: "93.184.217.1\n", Etag: `"b1"`}
	c.Steps = []e2eStep{c.Steps[first], {Serve: map[string]e2eBody{"e2e1_v4a": {Text: "93.184.221.1\n", Etag: `"new"`}},
		Request: Request{Trigger: "apply"}}}
	snapshot := func(limit string) e2eExpect {
		raw := string(c.Expect[first].Snapshot)
		for old, now := range map[string]string{`"suppression": false`: `"suppression": true`, `"suppressionCidr": 0`: `"suppressionCidr": ` + limit} {
			if n := strings.Count(raw, old); n != 1 {
				t.Fatalf("the corpus case holds %s %d times, want once", old, n)
			}
			raw = strings.Replace(raw, old, now, 1)
		}
		return e2eExpect{Snapshot: json.RawMessage(raw)}
	}
	c.Expect = []e2eExpect{snapshot("0"), snapshot("24")}

	begin := func(t *testing.T) *e2eSandbox {
		sb := newE2ESandbox(t, c, "")
		if err := sb.run(t, c, first); err != nil {
			t.Fatalf("the first Update: %v\n%s", err, logText(t, sb.log))
		}
		return sb
	}
	asked := func(sb *e2eSandbox) []string {
		sb.mu.Lock()
		defer sb.mu.Unlock()
		return slices.Clone(sb.auth)
	}
	var old, want string
	t.Run("uninterrupted", func(t *testing.T) {
		sb := begin(t)
		old = sb.published(t)
		if err := sb.run(t, c, apply); err != nil {
			t.Fatalf("the apply: %v\n%s", err, logText(t, sb.log))
		}
		want = sb.published(t)
	})
	if want == "" || want == old {
		t.Fatalf("the uninterrupted apply published no other list: %s", want)
	}
	var names []string
	for _, s := range stages {
		if s.run != nil {
			names = append(names, s.name)
		}
	}
	// a boundary comes before its stage: the debt is recorded in the change detection and paid in the settle
	from, to := slices.Index(names, "change-detection")+1, slices.Index(names, "settle")
	for i, at := range names {
		t.Run(at, func(t *testing.T) {
			t.Parallel()
			sb := begin(t)
			state, before := filepath.Dir(sb.log.Name()), len(asked(sb))
			if err := os.WriteFile(filepath.Join(state, "kill"), []byte(at), 0o600); err != nil {
				t.Fatal(err)
			}
			err := sb.run(t, c, apply)
			if reached := e2eLines(t, filepath.Join(state, "reached")); err == nil || len(reached) == 0 || reached[len(reached)-1] != at {
				t.Fatalf("the worker was not killed at %s: Run = %v, boundaries reached %q", at, err, reached)
			}
			if err := os.Remove(filepath.Join(state, "kill")); err != nil {
				t.Fatal(err)
			}
			sb.whole(t)
			if got := ApplyOwed(state); got != (i >= from && i <= to) {
				t.Errorf("after the kill an apply is owed: %v", got)
			}
			if err := sb.run(t, c, apply); err != nil {
				t.Fatalf("the next apply: %v\n%s", err, logText(t, sb.log))
			}
			sb.whole(t)
			if got := sb.published(t); got != want {
				t.Errorf("the next apply did not converge on what one uninterrupted apply publishes:\n have %s\n want %s", got, want)
			}
			if got := asked(sb)[before:]; len(got) != 0 {
				t.Errorf("the applies asked the feed server for %q, want nothing", got)
			}
			if st := readUpdaterState(state); st.ApplyOwed || len(st.PendingFeeds) != 0 {
				t.Errorf("after the next apply: owed %v, pending %q", st.ApplyOwed, st.PendingFeeds)
			}
		})
	}
}
