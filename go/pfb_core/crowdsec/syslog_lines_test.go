package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var datagram = regexp.MustCompile(`(?s)^(<\d+>)[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d pfb_crowdsec\[(\d+)\]: (.*)\n$`)

// line is a datagram without what changes from run to run: "<priority>text". The tag, this process's id, the time's form and the
// final newline are checked.
func line(t *testing.T, got string) string {
	t.Helper()
	m := datagram.FindStringSubmatch(got)
	if m == nil || m[2] != strconv.Itoa(os.Getpid()) {
		t.Fatalf("datagram = %q; want <priority>time pfb_crowdsec[%d]: text", got, os.Getpid())
	}
	return m[1] + m[3]
}

// since is every line the rig's syslogd got so far. The writes are synchronous, so a datagram of the test's own ends them.
func (r *syslogRig) since() (lines []string) {
	r.t.Helper()
	end, err := net.Dial("unixgram", r.conn.LocalAddr().String())
	if err != nil {
		r.t.Fatal(err)
	}
	defer end.Close()
	if _, err := end.Write([]byte("end")); err != nil {
		r.t.Fatal(err)
	}
	for got := r.next(); got != "end"; got = r.next() {
		lines = append(lines, line(r.t, got))
	}
	if r.fallback.Len() != 0 {
		r.t.Fatalf("Core's log = %q; want nothing while syslog takes the lines", r.fallback)
	}
	return lines
}

func bannedJSON(id int, kind, value string) string {
	return fmt.Sprintf(`{"id":%d,"origin":"crowdsec","type":%q,"scope":"Ip","value":%q,"duration":"4h","scenario":"s"}`, id, kind, value)
}

func failing(op string) func(tablesCall) error {
	return func(c tablesCall) error {
		if c.op == op {
			return errors.New("pfctl: {err} %s\x1b failed")
		}
		return nil
	}
}

// Every line the bouncer logs reaches syslog with these bytes: facility daemon with the severity of its level (debug 31, info 30,
// warning 28, error 27), and its text. The Status subtab, its users' filters and remote syslog read them.
func TestEveryBouncerLineKeepsItsSyslogBytes(t *testing.T) {
	ctx := context.Background()
	leaky := errors.New("bad key " + testKey + " said\nthe {err} LAPI")
	const hidden = `bad key [redacted] said\x0athe {err} LAPI`
	pull := func(h *harness, _ *appSecClient) { _ = h.d.pull(ctx) }
	for _, c := range []struct {
		name    string
		replies []lapiReply
		synced  bool // setup and a first pull of startupBody come before, unchecked
		do      func(h *harness, appSec *appSecClient)
		want    []string
	}{
		{"a first pull", []lapiReply{ok(startupBody)}, false, pull, []string{
			"<30>level=info msg=crowdsec_v4: replaced with the full set of 3 values",
			"<30>level=info msg=crowdsec_v6: replaced with the full set of 2 values",
			"<31>level=debug msg=killed the states of 3 new addresses, where they had any"}},
		{"values added, deleted, invalid and skipped", []lapiReply{ok(`{"new":[` + strings.Join([]string{bannedJSON(50, "ban", "bad-1"),
			bannedJSON(51, "ban", "bad\n"+testKey), bannedJSON(52, "ban", "bad-3"), bannedJSON(53, "ban", "bad-4"), bannedJSON(54, "captcha", "192.0.2.1"),
			bannedJSON(55, "ban", "192.0.2.7")}, ",") + `],"deleted":[` + bannedJSON(1, "ban", "198.51.100.10") + `]}`)}, true, pull, []string{
			`<28>level=warning msg=ignored 4 invalid ban values (first: bad-1, bad\x0a[redacted], bad-3)`,
			"<31>level=debug msg=skipped 1 decisions that are not ip or range bans",
			"<30>level=info msg=crowdsec_v4: 1 values deleted",
			"<30>level=info msg=crowdsec_v4: 1 values added",
			"<31>level=debug msg=killed the states of 1 new addresses, where they had any"}},
		{"a pull the LAPI refuses", []lapiReply{{403, "{\"message\":\"<no>\ttab\"}"}}, true, pull, []string{
			`<27>level=error msg=LAPI pull failed: GET /v1/decisions/stream: HTTP 403 Forbidden: {"message":"<no>\x09tab"}`}},
		{"a pull whose error repeats the key", nil, true, func(h *harness, _ *appSecClient) { _ = h.d.finishPull(ctx, false, nil, leaky) }, []string{
			"<27>level=error msg=LAPI pull failed: " + hidden}},
		{"a table that cannot be updated, then is restored", []lapiReply{ok(`{"new":[` + bannedJSON(60, "ban", "192.0.2.60") + `]}`)}, true,
			func(h *harness, _ *appSecClient) { h.pf.failOn = failing("patch"); _ = h.d.pull(ctx) }, []string{
				`<27>level=error msg=updating table crowdsec_v4: pfctl: {err} %s\x1b failed`,
				"<30>level=info msg=crowdsec_v4: restored 4 values (table was holding 3)",
				"<31>level=debug msg=killed the states of 1 new addresses, where they had any"}},
		{"states that cannot be killed", []lapiReply{ok(`{"new":[` + bannedJSON(60, "ban", "192.0.2.60") + `]}`)}, true,
			func(h *harness, _ *appSecClient) { h.pf.failOn = failing("kill"); _ = h.d.pull(ctx) }, []string{
				"<30>level=info msg=crowdsec_v4: 1 values added",
				`<27>level=error msg=killing the states of 1 new addresses: pfctl: {err} %s\x1b failed`}},
		{"tables that cannot be read", nil, true, func(h *harness, _ *appSecClient) { h.pf.failOn = failing("counts"); h.d.reconcile(ctx) }, []string{
			`<27>level=error msg=reading the tables: pfctl: {err} %s\x1b failed`}},
		{"a missing table", nil, true, func(h *harness, _ *appSecClient) { h.pf.killTable(tableV6); h.d.reconcile(ctx) }, []string{
			"<30>level=info msg=crowdsec_v6: restored 2 values (table was missing)"}},
		{"a missing table that cannot be created", nil, true, func(h *harness, _ *appSecClient) {
			h.pf.killTable(tableV6)
			h.pf.failOn = failing("ensure")
			h.d.reconcile(ctx)
		}, []string{`<27>level=error msg=creating table crowdsec_v6: pfctl: {err} %s\x1b failed`}},
		{"a missing table that cannot be replaced", nil, true, func(h *harness, _ *appSecClient) {
			h.pf.killTable(tableV6)
			h.pf.failOn = failing("replace")
			h.d.reconcile(ctx)
		}, []string{`<27>level=error msg=replacing table crowdsec_v6: pfctl: {err} %s\x1b failed`}},
		{"counters that cannot be read", nil, true, func(h *harness, _ *appSecClient) { h.pf.failOn = failing("counters"); h.d.readCounters(ctx) }, []string{
			`<28>level=warning msg=reading the rule counters: pfctl: {err} %s\x1b failed`}},
		{"usage posts", nil, true, func(h *harness, _ *appSecClient) { h.d.finishUsage(nil); h.d.finishUsage(leaky) }, []string{
			"<31>level=debug msg=usage metrics sent",
			"<28>level=warning msg=usage metrics not sent: " + hidden}},
		{"an AppSec request that fails", nil, true, func(_ *harness, appSec *appSecClient) { _, _, _ = appSec.onFailure(leaky) }, []string{
			"<28>level=warning msg=appsec evaluation failed (passthrough): " + hidden}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newSyslogRig(t)
			if c.synced {
				c.replies = append([]lapiReply{ok(startupBody)}, c.replies...)
			}
			h, appSec := r.harness(c.replies...)
			if err := h.d.setup(ctx); err != nil {
				t.Fatal(err)
			}
			if c.synced {
				if err := h.d.pull(ctx); err != nil {
					t.Fatal(err)
				}
				r.since()
			}
			c.do(h, appSec)
			if got := r.since(); strings.Join(got, "\n") != strings.Join(c.want, "\n") {
				t.Errorf("syslog got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}

	t.Run("a request that panics", func(t *testing.T) {
		r := newSyslogRig(t)
		h, _ := r.harness()
		var err error
		func() { defer h.d.recovered(&err); panic("boom " + testKey) }()
		got := r.since()
		if len(got) != 1 || !strings.HasPrefix(got[0], `<27>level=error msg=LAPI request panicked: boom [redacted]\x0agoroutine `) ||
			!strings.Contains(got[0], `(*daemon).recovered(`) {
			t.Errorf("syslog got %q; want the panic, the key redacted, and where it happened, on one line", got)
		}
	})

	t.Run("a refused start", func(t *testing.T) {
		r := newSyslogRig(t)
		r.refused(leaky, testKey)
		if got, want := strings.Join(r.since(), "\n"), "<27>level=error msg=not started: "+hidden; got != want {
			t.Errorf("syslog got %q, want %q", got, want)
		}
	})

	t.Run("a whole run", func(t *testing.T) {
		r := newSyslogRig(t)
		lapi := newStubLAPI(t, ok(startupBody))
		url := lapi.srv.URL + "/" + testKey + "/" // whoever runs the LAPI behind a path may put anything there
		b, err := r.start(Config{APIURL: url, APIKey: testKey, LogLevel: "info"}, newFakeTables())
		if err != nil {
			t.Fatal(err)
		}
		if got, want := line(t, r.next()), "<30>level=info msg=pfb_crowdsec 0.1.0 starting: LAPI "+lapi.srv.URL+
			"/[redacted]/, tables crowdsec_v4 and crowdsec_v6, every 10s"; got != want {
			t.Errorf("first line = %q, want %q", got, want)
		}
		b.FilterReloaded()
		got := ""
		for !strings.Contains(got, "filter reloaded") {
			got = line(t, r.next())
		}
		if got != "<30>level=info msg=filter reloaded: checking the tables" {
			t.Errorf("the reload's line = %q", got)
		}
		b.Stop()
		if got := r.since(); len(got) == 0 || got[len(got)-1] != "<30>level=info msg=stopped" {
			t.Errorf("last lines = %q, want the stop last", got)
		}
	})

	t.Run("a run that panics", func(t *testing.T) {
		r := newSyslogRig(t)
		tables := newFakeTables()
		tables.failOn = func(c tablesCall) error {
			if c.op == "replace" {
				panic("boom " + testKey)
			}
			return nil
		}
		b, err := r.start(Config{APIURL: newStubLAPI(t, ok(startupBody)).srv.URL + "/", APIKey: testKey}, tables)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-b.Done():
		case <-time.After(time.Minute):
			t.Fatal("STUCK/ENVIRONMENT: the bouncer did not stop on its panic within a minute")
		}
		got := r.since()
		if len(got) != 2 || !strings.HasPrefix(got[1], `<27>level=error msg=stopped on a panic: boom [redacted]\x0agoroutine `) ||
			!strings.Contains(got[1], "(*daemon).replace(") {
			t.Errorf("syslog got %q; want the start, then the panic, the key redacted, and where it happened", got)
		}
	})
}
