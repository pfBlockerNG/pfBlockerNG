package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// savedRun runs a bouncer with SPOA on until its first pull of handoverBody (a ban of 198.51.100.10, a captcha of 192.0.2.50) and
// stops it, as a restart of Core does. It returns that bouncer's Config and its LAPI, which fails from then on.
func savedRun(t *testing.T) (Config, *stubLAPI) {
	t.Helper()
	lapi := newStubLAPI(t, ok(handoverBody))
	cfg := Config{APIURL: lapi.srv.URL + "/", APIKey: testKey, SPOA: true, DecisionsFile: filepath.Join(t.TempDir(), "decisions.json")}
	b, err := start(cfg, textPort(io.Discard), new(slog.LevelVar), newFakeTables(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	waitStatus(t, b, "the first run's first pull", func(st *Status) bool { return st.LastPull != 0 })
	b.Stop()
	lapi.push(lapiReply{http.StatusBadGateway, `upstream down`})
	return cfg, lapi
}

// restarted starts a bouncer with cfg and no bouncer before it, as a new Core does, and returns it with its log once its own first
// pull ended (wait: what that is).
func restarted(t *testing.T, cfg Config, wait string, ended func(*Status) bool) (*Bouncer, *lockedWriter) {
	t.Helper()
	logs := &lockedWriter{w: &bytes.Buffer{}}
	b, err := start(cfg, textPort(logs), new(slog.LevelVar), newFakeTables(), nil)
	if err != nil {
		t.Fatalf("the restarted bouncer did not start: %v", err)
	}
	t.Cleanup(b.Stop)
	waitStatus(t, b, wait, ended)
	return b, logs
}

func failedPull(st *Status) bool { return st.LAPIErrors != 0 }

func waitStatus(t *testing.T, b *Bouncer, what string, done func(*Status) bool) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
		if st := b.Status(); st != nil && done(st) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("STUCK/ENVIRONMENT: %s not within a minute; status %+v", what, b.Status())
		}
	}
}

// editSaved rewrites the saved file's JSON through edit.
func editSaved(t *testing.T, path string, edit func(map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the first run saved no decisions: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("the saved decisions are no JSON object: %v\n%s", err, raw)
	}
	edit(doc)
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// savedValues are the values the file holds, sorted; nil when it is missing.
func savedValues(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var doc savedFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("the saved decisions do not parse: %v\n%s", err, raw)
	}
	out := []string{}
	for _, d := range doc.Decisions {
		out = append(out, d.Value)
	}
	slices.Sort(out)
	return out
}

// Scenario: Core restarts (a reboot, an upgrade) while the LAPI is down. Given the decisions the last bouncer saved, when the new
// bouncer's first pull fails, then it answers the SPOA from them, as the pf tables keep their bans (#4391).
func TestARestartedCoreAnswersFromTheSavedDecisionsWhileTheLAPIIsDown(t *testing.T) {
	cfg, _ := savedRun(t)
	if fi, err := os.Stat(cfg.DecisionsFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the saved decisions: %v, %v; want a file of mode 0600", fi, err)
	}
	b, _ := restarted(t, cfg, "the failed first pull after the restart", failedPull)
	for ip, want := range map[string]string{"198.51.100.10": "ban", "192.0.2.50": "captcha", "198.51.100.99": "bypass"} {
		if got := remediation(b, ip); got != want {
			t.Errorf("after a restart with the LAPI down, the bouncer answers %s with %q; want %q", ip, got, want)
		}
	}
}

// Scenario: a decision expires while Core is down. When the file is loaded, that decision is dropped and the others answer.
func TestSavedDecisionsThatExpiredWhileCoreWasDownAreDropped(t *testing.T) {
	cfg, _ := savedRun(t)
	editSaved(t, cfg.DecisionsFile, func(doc map[string]any) {
		for _, d := range doc["decisions"].([]any) {
			if d := d.(map[string]any); d["value"] == "198.51.100.10" {
				d["until"] = time.Now().Add(-time.Hour).Unix()
			}
		}
	})
	b, _ := restarted(t, cfg, "the failed first pull after the restart", failedPull)
	for ip, want := range map[string]string{"198.51.100.10": "bypass", "192.0.2.50": "captcha"} {
		if got := remediation(b, ip); got != want {
			t.Errorf("with the ban of 198.51.100.10 expired, the restarted bouncer answers %s with %q; want %q", ip, got, want)
		}
	}
}

// A saved file Core cannot use is logged once and starts the bouncer with no decisions: it never keeps the bouncer from starting.
func TestAnUnusableSavedFileStartsEmptyAndSaysWhy(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, path string){
		"corrupt": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(`{"version":1,"decisions":[{"value":`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"another format version": func(t *testing.T, path string) {
			editSaved(t, path, func(doc map[string]any) { doc["version"] = 2 })
		},
		"unreadable": func(t *testing.T, path string) { // a folder in its place: unreadable as a file, also for root
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := savedRun(t)
			spoil(t, cfg.DecisionsFile)
			b, logs := restarted(t, cfg, "the failed first pull after the restart", failedPull)
			if got := remediation(b, "198.51.100.10"); got != "bypass" {
				t.Errorf("from a %s file, the bouncer answers 198.51.100.10 with %q; want bypass", name, got)
			}
			if n := strings.Count(logs.String(), "saved SPOA decisions"); n != 1 {
				t.Errorf("a %s file is logged %d times; want once. Log:\n%s", name, n, logs)
			}
		})
	}
}

// Saved decisions belong to the LAPI address they came from, whatever the key: the decision stream is the LAPI's, the same for every
// bouncer key. Another address does not use them; another spelling of the same address (its trailing slash) does.
func TestSavedDecisionsAreBoundToTheLAPIAddressAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"another key":          {func(c *Config) { c.APIKey = testKey + "-new" }, "ban"},
		"no trailing slash":    {func(c *Config) { c.APIURL = strings.TrimSuffix(c.APIURL, "/") }, "ban"},
		"another address path": {func(c *Config) { c.APIURL += "v2/" }, "bypass"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := savedRun(t)
			tc.change(&cfg)
			b, _ := restarted(t, cfg, "the failed first pull after the restart", failedPull)
			if got := remediation(b, "198.51.100.10"); got != tc.want {
				t.Errorf("after %s, the restarted bouncer answers 198.51.100.10 with %q; want %q", name, got, tc.want)
			}
		})
	}
}

// The saved file holds nothing derived from the API key: neither the key nor a hash of anything.
func TestTheSavedDecisionsHoldNothingOfTheKey(t *testing.T) {
	cfg, _ := savedRun(t)
	raw, err := os.ReadFile(cfg.DecisionsFile)
	if err != nil {
		t.Fatalf("the first run saved no decisions: %v", err)
	}
	if strings.Contains(string(raw), testKey) {
		t.Errorf("the saved decisions hold the API key:\n%s", raw)
	}
	if hash := regexp.MustCompile(`[0-9a-fA-F]{32,}`).Find(raw); hash != nil {
		t.Errorf("the saved decisions hold a hash, %s:\n%s", hash, raw)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSuffix(cfg.APIURL, "/") + "/v1/decisions/stream"; doc["lapi"] != want || len(doc) != 3 || doc["version"] == nil || doc["decisions"] == nil {
		t.Errorf("the saved file is %s; want only version, decisions and lapi %q", raw, want)
	}
}

// Scenario: the LAPI answers after the restart. Its first full pull replaces the saved decisions entirely.
func TestTheFirstPullReplacesTheSavedDecisions(t *testing.T) {
	cfg, lapi := savedRun(t)
	lapi.push(ok(`{"new":[{"id":9,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.7","duration":"4h","scenario":"s"}],"deleted":[]}`))
	b, _ := restarted(t, cfg, "the first pull after the restart", func(st *Status) bool { return st.LastPull != 0 })
	for ip, want := range map[string]string{"198.51.100.10": "bypass", "192.0.2.50": "bypass", "203.0.113.7": "ban"} {
		if got := remediation(b, ip); got != want {
			t.Errorf("after the first pull of the restarted bouncer, it answers %s with %q; want %q", ip, got, want)
		}
	}
	if got := savedValues(t, cfg.DecisionsFile); !slices.Equal(got, []string{"203.0.113.7"}) {
		t.Errorf("after that pull the file holds %q; want only 203.0.113.7", got)
	}
}

// A bouncer started with the SPOA off answers nothing from decisions, and removes the saved ones: they would be stale by the time the
// SPOA is turned on again.
func TestABouncerWithTheSPOAOffRemovesTheSavedDecisions(t *testing.T) {
	cfg, _ := savedRun(t)
	if _, err := os.Stat(cfg.DecisionsFile); err != nil {
		t.Fatalf("before-state: the first run saved no decisions: %v", err)
	}
	cfg.SPOA = false
	b, err := start(cfg, textPort(io.Discard), new(slog.LevelVar), newFakeTables(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	if _, err := os.Stat(cfg.DecisionsFile); !os.IsNotExist(err) {
		t.Errorf("with the SPOA off, the saved decisions are still there (stat: %v)", err)
	}
}

// The decisions are written when a pull changed them, at most once every ten minutes (saveEvery): a change within that time of the
// last write waits for it to pass, an unchanged set is not written again, and a stop writes what still waits.
func TestTheDecisionsAreWrittenWhenTheyChangedAtMostOnceEveryTenMinutes(t *testing.T) {
	addX := `{"new":[{"id":7,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.7","duration":"4h","scenario":"s"}],"deleted":[]}`
	addY := `{"new":[{"id":8,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.8","duration":"4h","scenario":"s"}],"deleted":[]}`
	addZ := `{"new":[{"id":9,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.9","duration":"4h","scenario":"s"}],"deleted":[]}`
	h := newHarness(t, ok(handoverBody), ok(emptyDelta), ok(addX), ok(emptyDelta), ok(emptyDelta), ok(emptyDelta), ok(addZ), ok(addY))
	h.cfg.SPOA, h.cfg.DecisionsFile = true, filepath.Join(t.TempDir(), "decisions.json")
	h.d = newDaemon(h.cfg, h.d.log, h.pf, h.d.api, func() time.Time { return h.now })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	path := h.cfg.DecisionsFile
	stat := func() os.FileInfo {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatalf("no saved decisions: %v", err)
		}
		return fi
	}
	pull := func(after time.Duration) {
		t.Helper()
		h.now = h.now.Add(after)
		if err := h.d.pull(ctx); err != nil {
			t.Fatal(err)
		}
	}
	both := []string{"192.0.2.50", "198.51.100.10"}

	pull(0)
	if got := savedValues(t, path); !slices.Equal(got, both) {
		t.Fatalf("after the first pull the file holds %q; want %q", got, both)
	}
	first := stat()
	pull(10 * time.Second) // nothing changed
	if !os.SameFile(first, stat()) {
		t.Error("a pull that changed nothing wrote the file again")
	}
	pull(10 * time.Second) // 203.0.113.7 added, 20 s after the write
	if got := savedValues(t, path); !slices.Equal(got, both) {
		t.Errorf("20 s after the last write the file holds %q; want it unchanged, %q", got, both)
	}
	pull(time.Minute) // nothing new, and the change waits: 80 s after the write
	if got := savedValues(t, path); !slices.Equal(got, both) {
		t.Errorf("80 s after the last write the file holds %q; want it unchanged, %q", got, both)
	}
	pull(10 * time.Minute) // nothing new, but the change waits and ten minutes have passed
	withX := []string{"192.0.2.50", "198.51.100.10", "203.0.113.7"}
	if got := savedValues(t, path); !slices.Equal(got, withX) {
		t.Errorf("ten minutes after the last write the file holds %q; want %q", got, withX)
	}
	written := stat()
	pull(10 * time.Minute) // nothing changed since that write
	if !os.SameFile(written, stat()) {
		t.Error("a pull that changed nothing since the last write wrote the file again")
	}

	pull(0) // 203.0.113.9 added, ten minutes after the last write
	withZ := append(slices.Clone(withX), "203.0.113.9")
	if got := savedValues(t, path); !slices.Equal(got, withZ) {
		t.Errorf("ten minutes after the last write, a change leaves the file holding %q; want %q", got, withZ)
	}

	// a change within ten minutes of that write, then the bouncer stops: the stop writes it
	ticks := make(chan time.Time)
	events := make(chan string, 16)
	result := make(chan error, 1)
	go func() { h.d.run(ctx, ticks, nil, nil, nil, func(e string) { events <- e }); result <- nil }()
	if e := nextEvent(t, events, result); e != "pull" {
		t.Fatalf("first event = %q; want the pull adding 203.0.113.8", e)
	}
	withY := append(slices.Clone(withZ), "203.0.113.8")
	slices.Sort(withY)
	if got := savedValues(t, path); !slices.Equal(got, withZ) {
		t.Errorf("right after the pull adding 203.0.113.8 the file holds %q; want it unchanged, %q", got, withZ)
	}
	stopRun(t, cancel, result)
	if got := savedValues(t, path); !slices.Equal(got, withY) {
		t.Errorf("after the bouncer stopped the file holds %q; want %q", got, withY)
	}
}
