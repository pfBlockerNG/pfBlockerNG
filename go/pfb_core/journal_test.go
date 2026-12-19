package main

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/journalport/journaltest"
)

// Scenario (#4980): each log that has a journal goes there, and its files are neither written nor served; a log without one keeps its
// files, its rows in unified.log included.
func TestEachLogGoesToItsJournalOrToItsFiles(t *testing.T) {
	firewallLogs, dnsLogs := []string{"ip_block.log", "ip_permit.log", "ip_match.log"}, []string{"dnsbl.log", "dns_reply.log"}
	for name, c := range map[string]struct{ firewall, dns bool }{
		"no journal": {}, "the firewall's": {firewall: true}, "pfB-DNS's": {dns: true}, "both": {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scratchDir(t)
			writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked.example"))
			const old = "a row from before\n"
			for _, log := range append(slices.Concat(firewallLogs, dnsLogs), "unified.log", "extras.log") {
				writeFile(t, filepath.Join(dir, "log", log), old)
			}
			args := []string{"--firewall-events", "--geoip-dir", filepath.Join(dir, "geoip")}
			var firewallJournal, dnsJournal *journaltest.Journal
			if c.firewall {
				path := filepath.Join(dir, "journal.fw")
				firewallJournal = journaltest.Listen(t, path)
				args = append(args, "--firewall-journal", path)
			}
			if c.dns {
				path := filepath.Join(dir, "journal.dns")
				dnsJournal = journaltest.Listen(t, path)
				args = append(args, "--dns-journal", path)
			}
			core := startDNSCore(t, dir, map[string]any{"replyLogging": true}, args...)

			wantJSON(t, core.post("FirewallEvents", eventsBody(t, "a-1", 0, blocked("198.51.100.1"))), 200, `{}`)
			core.ask("blocked.example", dnsmessage.TypeA)
			core.ask("allowed.example", dnsmessage.TypeA)
			if c.firewall {
				if e := firewallJournal.Next(); e["PFB_DESTINATION"] != "198.51.100.1" || e["PFB_KIND"] != "firewall" {
					t.Errorf("the firewall's journal got %q", e)
				}
			}
			if c.dns {
				for _, want := range [][2]string{{"dnsbl", "blocked.example"}, {"dns_reply", "allowed.example"}} {
					for { // Core's own probes make replies too
						if e := dnsJournal.Next(); e["PFB_KIND"] == want[0] && e["PFB_QNAME"] == want[1] {
							break
						}
					}
				}
			}

			replaced := map[string]bool{"unified.log": c.firewall && c.dns}
			for _, log := range firewallLogs {
				replaced[log] = c.firewall
			}
			for _, log := range dnsLogs {
				replaced[log] = c.dns
			}
			var listed struct{ Files []string }
			if err := json.Unmarshal([]byte(core.post("ListLogs", `{"type":"corelogs"}`).body), &listed); err != nil {
				t.Fatal(err)
			}
			for log, gone := range replaced {
				if slices.Contains(listed.Files, log) == gone {
					t.Errorf("ListLogs gives %q; want %s there: %t", listed.Files, log, !gone)
				}
				status := 200
				if gone {
					status = 400
				}
				if got := core.post("ReadLog", `{"type":"corelogs","tail":1,"name":"`+log+`"}`); got.status != status {
					t.Errorf("ReadLog of %s = %d, want %d", log, got.status, status)
				}
			}
			if !slices.Contains(listed.Files, "extras.log") {
				t.Errorf("ListLogs gives %q; want the logs that are no rows too", listed.Files)
			}

			core.stop() // it writes what it took
			read := func(log string) string { return strings.TrimPrefix(readFile(t, filepath.Join(dir, "log", log)), old) }
			for log, want := range map[string]string{"ip_block.log": "198.51.100.1", "dnsbl.log": "blocked.example", "dns_reply.log": "allowed.example"} {
				inUnified := strings.Contains(read("unified.log"), want)
				if got := read(log); replaced[log] && (got != "" || inUnified) || !replaced[log] && (!strings.Contains(got, want) || !inUnified) {
					t.Errorf("%s got %q, and unified.log has it: %t; want it in files: %t", log, got, inUnified, !replaced[log])
				}
			}
			if replaced["unified.log"] && read("unified.log") != "" {
				t.Errorf("unified.log got %q", read("unified.log"))
			}
		})
	}
}

// Scenario (#4980): pfB-DNS's journal needs neither the firewall's events nor their journal, and no log is written without it.
func TestTheDNSJournalNeedsNoFirewallEvents(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked.example"))
	path := filepath.Join(dir, "journal.dns")
	journal := journaltest.Listen(t, path)
	core := startDNSCore(t, dir, nil, "--dns-journal", path)
	core.ask("blocked.example", dnsmessage.TypeA)
	if e := journal.Next(); e["PFB_KIND"] != "dnsbl" || e["PFB_QNAME"] != "blocked.example" {
		t.Errorf("the journal got %q, want the block", e)
	}
	core.stop()
	if _, err := os.Stat(filepath.Join(dir, "log", "dnsbl.log")); err == nil {
		t.Error("dnsbl.log is written with a journal")
	}
}

// Scenario (#4980): a journal that does not read holds up neither an answer nor a call, and Core says how many entries it lost.
func TestAFullJournalHoldsNothingUp(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked.example"))
	path := filepath.Join(dir, "journal") // one for both
	journaltest.Listen(t, path)
	core := startDNSCore(t, dir, nil, "--firewall-events", "--geoip-dir", filepath.Join(dir, "geoip"), "--firewall-journal", path, "--dns-journal", path)
	events := slices.Repeat([]firewall.Event{blocked("198.51.100.1")}, 2000) // more than the socket takes
	for _, id := range []string{"a-1", "a-2"} {
		wantJSON(t, core.post("FirewallEvents", eventsBody(t, id, 0, events...)), 200, `{}`)
	}
	core.ask("blocked.example", dnsmessage.TypeA)
	core.stop()
	if log := core.stderr.String(); !strings.Contains(log, "entries were lost: the journal at "+path) {
		t.Errorf("Core logged %q, want the count of what the journal did not take", log)
	}
}

// Scenario (#4980): a journal flag that cannot work is a usage error that names it.
func TestTheJournalFlagsAreRefusedWithoutTheirLog(t *testing.T) {
	stopped, stop := context.WithCancel(t.Context())
	stop() // a Core that takes the flags ends at once
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--firewall-journal", "/run/j"}, "--firewall-journal needs --firewall-events"},
		{[]string{"--dns-journal", "/run/j"}, "--dns-journal needs --dns-host"},
		{[]string{"--firewall-journal", "run/j"}, `"run/j" is not an absolute path`},
		{[]string{"--dns-journal", ""}, `"" is not an absolute path`},
	} {
		var stderr strings.Builder
		if code := run(stopped, coreArgs(scratchDir(t), "run", c.args...), &stderr); code != 2 || !strings.Contains(stderr.String(), c.want) {
			t.Errorf("%q: exit %d, %q; want 2 and %q", c.args, code, stderr.String(), c.want)
		}
	}
}

// Scenario (#4980): what the event log still writes as Core stops reaches the journal's port before that stops: with no socket, each
// event is counted as lost.
func TestAStoppingCoreCountsEveryEventItTook(t *testing.T) {
	dir := scratchDir(t)
	core := startCore(t, dir, append(dnsPaths(t, dir), "--firewall-events", "--geoip-dir", filepath.Join(dir, "geoip"), "--firewall-journal", filepath.Join(dir, "none"))...)
	const events = 4000
	for _, id := range []string{"a-1", "a-2"} {
		wantJSON(t, core.post("FirewallEvents", eventsBody(t, id, 0, slices.Repeat([]firewall.Event{blocked("198.51.100.1")}, events/2)...)), 200, `{}`)
	}
	core.stop()
	lost := 0
	for _, line := range regexp.MustCompile(`(\d+) entries were lost`).FindAllStringSubmatch(core.stderr.String(), -1) {
		n, _ := strconv.Atoi(line[1])
		lost += n
	}
	if lost != events {
		t.Errorf("Core counts %d lost entries, want %d", lost, events)
	}
}

// Scenario (#4980): the trim leaves the files a journal replaced alone, and trims the others.
func TestTheTrimLeavesTheLogsAJournalReplaced(t *testing.T) {
	for _, c := range []struct{ firewall, dns bool }{{}, {firewall: true}, {dns: true}, {true, true}} {
		dir := t.TempDir()
		replaced := replacedLogs(c.firewall, c.dns)
		values := map[string]any{}
		for _, l := range coreLogs {
			if l.setting != "" { // a log with no setting keeps its fixed cap, which two lines are under
				values["logMaxLines"+l.setting] = 1
			}
			writeFile(t, filepath.Join(dir, l.name), "a\nb\n")
		}
		lanes := laneSettingsOver(t, values, t.Logf)
		lanes.replaced = replaced
		if err := logTrimmer(dir, lanes)(); err != nil {
			t.Fatal(err)
		}
		for _, l := range coreLogs {
			want := "b\n"
			if slices.Contains(replaced, l.name) || l.setting == "" {
				want = "a\nb\n"
			}
			if got := readFile(t, filepath.Join(dir, l.name)); got != want {
				t.Errorf("%+v: %s = %q, want %q", c, l.name, got, want)
			}
		}
	}
}

// Scenario (#5010): Core without --log-dir takes only flags that need no file of it, and each refusal names what is missing.
func TestWhatNeedsALogFolderIsRefusedWithoutOne(t *testing.T) {
	stopped, stop := context.WithCancel(t.Context())
	stop() // a Core that takes the flags ends at once
	t.Chdir(t.TempDir())
	dir := scratchDir(t)
	logs, host := []string{"--log-dir", filepath.Join(dir, "log")}, []string{"--dns-host", "--db-dir", filepath.Join(dir, "db")}
	events := append(slices.Clone(host), "--firewall-events", "--geoip-dir", filepath.Join(dir, "geoip"))
	loop := []string{"--update-cmd", "/bin/true", "--update-loop"}
	mainLog := append(slices.Clone(loop), "--main-log", filepath.Join(dir, "main.log"))
	firewallJournal, dnsJournal := []string{"--firewall-journal", "/run/j"}, []string{"--dns-journal", "/run/j"}
	const (
		needsDNS    = "--dns-host needs --log-dir or --dns-journal"
		needsEvents = "--firewall-events needs --dns-host, --db-dir and --geoip-dir, and --log-dir or --firewall-journal"
		needsMain   = "--main-log needs --log-dir"
	)
	for _, c := range []struct {
		name       string
		args       []string
		bare, logs string // why it is refused without and with --log-dir; "": it is not
	}{
		{"the loop", loop, "", ""},
		{"the main log", mainLog, needsMain, ""},
		{"pfB-DNS", host, needsDNS, ""},
		{"pfB-DNS, journal", slices.Concat(host, dnsJournal), "", ""},
		{"events", events, needsEvents, ""},
		{"events, their journal", slices.Concat(events, firewallJournal), needsDNS, ""},
		{"events, pfB-DNS's journal", slices.Concat(events, dnsJournal), needsEvents, ""},
		{"events, both journals", slices.Concat(events, firewallJournal, dnsJournal), "", ""},
	} {
		for _, run1 := range []struct {
			args []string
			want string
		}{{c.args, c.bare}, {slices.Concat(c.args, logs), c.logs}} {
			var stderr strings.Builder
			code := run(stopped, coreArgs(scratchDir(t), "run", run1.args...), &stderr)
			if run1.want == "" && code == 2 || run1.want != "" && (code != 2 || !strings.Contains(stderr.String(), "pfb-core: "+run1.want+"\n")) {
				t.Errorf("%s: %q: exit %d, %q; want %q", c.name, run1.args, code, stderr.String(), run1.want)
			}
		}
	}
}

// Scenario (#5010): Core without --log-dir makes no log file, not in its working directory either, while it takes firewall events and
// answers queries, and its API serves every log type but Core's own logs.
func TestCoreWithoutALogFolderKeepsNoLog(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked.example"))
	firewallPath, dnsPath := filepath.Join(dir, "journal.fw"), filepath.Join(dir, "journal.dns")
	firewallJournal, dnsJournal := journaltest.Listen(t, firewallPath), journaltest.Listen(t, dnsPath)
	writeFile(t, filepath.Join(dir, "db", "deny", "A_v4.txt"), "192.0.2.1\n")
	core := startDNSCoreOn(t, dir, []string{"--dns-host", "--db-dir", filepath.Join(dir, "db")}, map[string]any{"replyLogging": true}, nil,
		"--geoip-dir", filepath.Join(dir, "geoip"), "--firewall-events", "--firewall-journal", firewallPath, "--dns-journal", dnsPath)
	waitFor(t, core.ready)
	core.addr = lastListener(t, core.runningCore)

	wantJSON(t, core.post("FirewallEvents", eventsBody(t, "a-1", 0, blocked("198.51.100.1"))), 200, `{}`)
	if e := firewallJournal.Next(); e["PFB_DESTINATION"] != "198.51.100.1" {
		t.Errorf("the firewall's journal got %q", e)
	}
	core.ask("blocked.example", dnsmessage.TypeA)
	core.ask("allowed.example", dnsmessage.TypeA)
	for _, want := range [][2]string{{"dnsbl", "blocked.example"}, {"dns_reply", "allowed.example"}} {
		for { // Core's own probes make replies too
			if e := dnsJournal.Next(); e["PFB_KIND"] == want[0] && e["PFB_QNAME"] == want[1] {
				break
			}
		}
	}
	wantJSON(t, core.post("ListLogs", `{"type":"denylogs"}`), 200, `{"files":["A_v4.txt"]}`)
	for _, call := range [][2]string{{"ListLogs", `{"type":"corelogs"}`}, {"ReadLog", `{"type":"corelogs","name":"error.log"}`},
		{"ClearLog", `{"requestId":"c1","type":"corelogs","name":"error.log"}`}} {
		if r := core.post(call[0], call[1]); r.status != 400 {
			t.Errorf("%s of Core's logs: %d %s, want 400", call[0], r.status, r.body)
		}
	}
	core.stop()
	files, err := os.ReadDir(cwd)
	if err != nil || len(files) != 0 {
		t.Errorf("the working directory holds %v (%v), want nothing", files, err)
	}
	if err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if filepath.Ext(path) == ".log" {
			t.Errorf("Core made %s", path)
		}
		return err
	}); err != nil {
		t.Error(err)
	}
	if trim := logTrimmer("", laneSettingsOver(t, map[string]any{}, t.Logf)); trim != nil {
		t.Error("the trim works without a log folder")
	}
}
