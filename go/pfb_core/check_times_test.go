//go:build linux || freebsd

package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// Scenario Outline: a download outside the schedule is a check of its feed (issue #5886)
//
//	Given an IPv4 group set to Never with the feeds Good, whose source answers, and Bad, whose source fails, both without a list
//	When a manual or an apply Update downloads them, whose apply succeeds or defers (exit 75)
//	Then GetSchedule answers a time of the last successful check for Good, and none for Bad
func TestADownloadOutsideTheScheduleIsACheck(t *testing.T) {
	for _, tc := range []struct{ trigger, exit, result string }{
		{"manual", "0", "success"}, {"apply", "0", "success"}, {"manual", "75", "skipped"}, {"apply", "75", "skipped"},
	} {
		t.Run(tc.trigger+", exit "+tc.exit, func(t *testing.T) {
			src := t.TempDir()
			if err := os.WriteFile(filepath.Join(src, "Good.txt"), []byte("93.184.216.1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			process.SetLink(linktest.Outpost(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
				u, err := url.Parse(strings.Join(j.Args, ""))
				if j.Name != "localfeed" || err != nil || filepath.Dir(u.Path) != src {
					return link.Outcome{Exit: 126, Err: "refused: not a feed of this test"}
				}
				b, err := os.ReadFile(u.Path)
				if err != nil {
					return link.Outcome{Exit: 1, Err: err.Error()}
				}
				_, _ = files[1].Write(b)
				return link.Outcome{}
			}, nil))
			t.Cleanup(func() { process.SetLink(nil) })
			feed := func(name string) map[string]any {
				return map[string]any{"id": feedID(name), "name": name, "url": "file://" + filepath.Join(src, name+".txt")}
			}
			entry := func(name string) map[string]any { return map[string]any{"ref": feedID(name)} }
			doc, err := json.Marshal(map[string]any{"version": 1, "revision": 5, "settings": map[string]any{
				"schedule": map[string]any{"scheduledUpdates": true, "weekday": 1, "hour": 3, "minute": 0},
				"feeds/ipv4": map[string]any{"feeds": []any{feed("Good"), feed("Bad")}, "groups": []any{map[string]any{"name": "Alpha",
					"action": "Deny_Inbound", "listClass": "deny", "entries": []any{entry("Good"), entry("Bad")}}}}}})
			if err != nil {
				t.Fatal(err)
			}
			holdQuarters(t)
			f := newFakeUpdate(t)
			if err := os.WriteFile(f.path, []byte("#!/bin/sh\ncat > /dev/null\n"+
				`[ `+tc.exit+` = 0 ] && printf '{"version":2,"applied":{"ip-set/Alpha/ipv4":"1"}}\n' >&3`+"\nexit "+tc.exit+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			flags, _ := loopFlags(t)
			c := startCore(t, scratchDir(t), append([]string{"--update-cmd", f.path, "--update-loop", "--settings-backend-cmd",
				newFakeAdapter(t, string(doc)).path}, flags...)...)
			checks := func() map[string]int64 {
				t.Helper()
				var v struct {
					LastSuccessfulCheck map[string]int64 `json:"lastSuccessfulCheck"`
				}
				r := c.post("GetSchedule", `{}`)
				if r.status != http.StatusOK || json.Unmarshal([]byte(r.body), &v) != nil {
					t.Fatalf("GetSchedule = %+v", r)
				}
				return v.LastSuccessfulCheck
			}
			if got := checks(); len(got) != 0 {
				t.Fatalf("before the Update: expected no check, actual %v", got)
			}

			wantJSON(t, c.post("StartUpdate", `{"requestId":"u1","trigger":"`+tc.trigger+`"}`), http.StatusOK, `{}`)
			end := c.waitFinished(tc.trigger)
			if end.Update.Result != tc.result {
				t.Fatalf("the Update ended %q, want %q\n%s", end.Update.Result, tc.result, end.Log)
			}
			if got := checks(); len(got) != 1 || got["ipv4:"+feedID("Good")] < end.Update.StartedAt {
				t.Errorf("expected one check, of Good since %d, actual %v\n%s", end.Update.StartedAt, got, end.Log)
			}
		})
	}
}
