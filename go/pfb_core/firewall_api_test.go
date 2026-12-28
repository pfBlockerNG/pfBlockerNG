package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// eventsCore serves FirewallEvents with consume, and returns what Core logged.
func eventsCore(t *testing.T, consume func([]firewall.Event)) (*harness, func() string) {
	t.Helper()
	var mu sync.Mutex
	var log strings.Builder
	h := start(t, func(o *options) {
		o.methods["FirewallEvents"] = firewallEvents(consume, func(format string, args ...any) {
			mu.Lock()
			defer mu.Unlock()
			fmt.Fprintf(&log, format+"\n", args...)
		})
	}, nil)
	return h, func() string { mu.Lock(); defer mu.Unlock(); return log.String() }
}

func blocked(dst string) firewall.Event {
	return firewall.Event{Time: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC), Action: firewall.Block, Interface: "em0", Direction: firewall.Out,
		Rule:     firewall.Rule{ID: "1770000001", List: "pfB_Top_v4", Side: firewall.Destination},
		Protocol: firewall.Protocol{Number: 17, Name: "udp"}, Source: netip.MustParseAddr("192.0.2.1"),
		Destination: netip.MustParseAddr(dst), Ports: &firewall.Ports{Source: 4000, Destination: 53}}
}

func eventsBody(t *testing.T, id string, lost int, events ...firewall.Event) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"requestId": id, "lost": lost, "events": events})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Scenario (#4723): Core hands a call's events to its consumer in order, once, however often the call is repeated.
func TestFirewallEventsReachTheConsumerOnce(t *testing.T) {
	var got []string
	h, log := eventsCore(t, func(events []firewall.Event) {
		for _, e := range events {
			got = append(got, e.Destination.String())
		}
	})
	body := eventsBody(t, "a-1", 0, blocked("198.51.100.1"), blocked("198.51.100.2"))
	for range 2 {
		wantJSON(t, h.post("/v1/FirewallEvents", body), 200, `{}`)
	}
	wantJSON(t, h.post("/v1/FirewallEvents", eventsBody(t, "a-2", 0, blocked("198.51.100.3"))), 200, `{}`)
	if want := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}; !slices.Equal(got, want) {
		t.Errorf("the consumer got %v, want %v", got, want)
	}
	if log() != "" {
		t.Errorf("nothing was lost, yet Core logged %q", log())
	}
}

// Scenario (#4723): Core logs the count of events the driver lost.
func TestFirewallEventsLogsTheLoss(t *testing.T) {
	h, log := eventsCore(t, func([]firewall.Event) {})
	wantJSON(t, h.post("/v1/FirewallEvents", eventsBody(t, "a-1", 42, blocked("198.51.100.1"))), 200, `{}`)
	if !strings.Contains(log(), "42 firewall events were lost") {
		t.Errorf("Core logged %q, want the 42 lost events", log())
	}
}

// Scenario (#4723): one event Core cannot use refuses the whole call, naming it, and the consumer gets none.
func TestFirewallEventsRefusesACallWithABadEvent(t *testing.T) {
	h, _ := eventsCore(t, func(events []firewall.Event) { t.Errorf("the consumer got %v", events) })
	bad := blocked("198.51.100.2")
	bad.Action = "reject"
	wantError(t, h.post("/v1/FirewallEvents", eventsBody(t, "a-1", 0, blocked("198.51.100.1"), bad)), 400, codeInvalidArgument, "events[1]")
	wantError(t, h.post("/v1/FirewallEvents", `{"requestId":"a-2","events":[]}`), 400, codeInvalidArgument, "events")
	wantError(t, h.post("/v1/FirewallEvents", `{"requestId":"a-3","lost":-1}`), 400, codeInvalidArgument, "lost")
}

// Scenario (#4724): Core with --firewall-events writes the events' logs, names what the platform's document names, follows a change of
// it, and puts pfB-DNS's rows into the unified log too.
func TestCoreWritesTheLogsOfTheFirewallEvents(t *testing.T) {
	dir := scratchDir(t)
	lines := func(name string) []string { return strings.Split(readFile(t, filepath.Join(dir, "log", name)), "\n") }
	has := func(name, part string) func() bool {
		return func() bool { return strings.Contains(strings.Join(lines(name), "\n"), part) }
	}
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked.example"))
	writeFile(t, filepath.Join(dir, "geoip", "cc", "US_v4.txt"), "198.51.100.0/24\n")
	c := startDNSCore(t, dir, map[string]any{"replyLogging": true}, "--firewall-events", "--geoip-dir", filepath.Join(dir, "geoip"))

	wantJSON(t, c.post("FirewallEvents", eventsBody(t, "a-1", 0, blocked("198.51.100.1"))), 200, `{}`)
	waitFor(t, has("ip_block.log", "198.51.100.1"))
	if row := lines("ip_block.log")[0]; !strings.Contains(row, ",US_v4,") || !strings.Contains(row, ",em0,em0,") {
		t.Errorf("the row %q, want its country's list and the device without a name", row)
	}

	wantJSON(t, c.post("CheckListed", `{"rows": [
		{"action": "block", "list": "pfB_Top_v4", "feed": "US_v4", "entry": "198.51.100.0/24", "address": "198.51.100.1"},
		{"action": "block", "list": "pfB_Top_v4", "feed": "CA_v4", "entry": "198.51.100.0/24", "address": "198.51.100.1"},
		{"action": "block", "list": "pfB_Top_v4", "feed": "Unknown", "entry": "Unknown", "address": "192.0.2.1"}]}`), 200,
		`{"rows": [{"listed": true, "feed": "", "entry": "", "alias": "", "reputation": "", "custom": false}, {"listed": false, "feed": "US_v4", "entry": "198.51.100.0/24", "alias": "", "reputation": "", "custom": false},
		{"listed": false, "feed": "", "entry": "", "alias": "", "reputation": "", "custom": false}]}`)
	for row, field := range map[string]string{`{"action": "reject", "address": "192.0.2.1"}`: "action", `{"action": "block", "address": "nowhere"}`: "address", `{"action": "block"}`: "address"} {
		wantError(t, c.post("CheckListed", `{"rows": [`+row+`]}`), 400, codeInvalidArgument, "rows[0]."+field)
	}

	var facts map[string]any
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(c.adapter.dir, "facts"))), &facts); err != nil {
		t.Fatal(err)
	}
	facts["firewall"] = map[string]any{"state": "loaded", "interfaces": map[string]string{"em0": "WAN"}}
	b, _ := json.Marshal(facts)
	replaceFile(t, filepath.Join(c.adapter.dir, "facts"), string(b), 0o600)
	wantJSON(t, c.post("PlatformChanged", `{}`), 200, `{}`)
	n := 1
	waitFor(t, func() bool { // the document is read after the answer: the events go on until one has the name
		n++
		c.post("FirewallEvents", eventsBody(t, fmt.Sprintf("a-%d", n), 0, blocked(fmt.Sprintf("198.51.100.%d", n%250+1))))
		return has("ip_block.log", ",WAN,")()
	})

	c.ask("blocked.example", dnsmessage.TypeA)
	c.ask("allowed.example", dnsmessage.TypeA)
	for log, name := range map[string]string{"dnsbl.log": "blocked.example", "dns_reply.log": "allowed.example"} {
		waitFor(t, has(log, name))
		waitFor(t, has("unified.log", lines(log)[0]))
	}
}

// Scenario (#4724): Core that stops has written every event it took.
func TestAStoppingCoreWritesTheEventsItTook(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked.example"))
	c := startDNSCore(t, dir, nil, "--firewall-events", "--geoip-dir", filepath.Join(dir, "geoip"))
	var events []firewall.Event
	for i := range 200 {
		events = append(events, blocked(fmt.Sprintf("198.51.100.%d", i+1)))
	}
	wantJSON(t, c.post("FirewallEvents", eventsBody(t, "a-1", 0, events...)), 200, `{}`)
	c.stop()
	if got := strings.Count(readFile(t, filepath.Join(dir, "log", "ip_block.log")), "\n"); got != len(events) {
		t.Errorf("ip_block.log has %d rows after the stop, want %d", got, len(events))
	}
}

// Scenario (#4724): each of settings/events' switches reaches what it switches, at the next event.
func TestTheEventLogFollowsTheSettings(t *testing.T) {
	backend := &csBackend{}
	st, err := settings.Load(backend, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	c := eventLogConfig("", "", "/share", "/share/cc", nil, st, t.Logf)
	if c.CountryDB != "/share/cc/.country.mmdb" || c.ASNDB != "/share/asn.mmdb" {
		t.Errorf("the events read the databases %q and %q, want that of the country lists and that of the share", c.CountryDB, c.ASNDB)
	}
	for _, want := range []struct {
		values map[string]any
		syslog bool
		eventlog.Settings
	}{
		{map[string]any{}, false, eventlog.Settings{}},
		{map[string]any{"syslog": true}, true, eventlog.Settings{}},
		{map[string]any{"rdns": true}, false, eventlog.Settings{RDNS: true}},
		{map[string]any{"asn": true}, false, eventlog.Settings{ASN: true}},
		{map[string]any{"etHeader": "IQ"}, false, eventlog.Settings{ETHeader: "IQ"}},
	} {
		backend.mu.Lock()
		backend.values = map[string]map[string]any{"events": want.values}
		backend.mu.Unlock()
		if _, err := st.Reload(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := c.Settings(); got != want.Settings || c.Security.Enabled(t.Context(), slog.LevelInfo) != want.syslog {
			t.Errorf("%v: settings %+v, syslog %t", want.values, got, !want.syslog)
		}
	}
}

// Scenario (#4724): --firewall-events without what it works with is a usage error.
func TestFirewallEventsNeedsItsFolders(t *testing.T) {
	var stderr strings.Builder
	args := coreArgs(scratchDir(t), "run", append(dnsPaths(t, scratchDir(t)), "--firewall-events")...)
	if code := run(t.Context(), args, &stderr); code != 2 || !strings.Contains(stderr.String(), "--firewall-events needs --dns-host, --db-dir and --geoip-dir, and --log-dir or --firewall-journal") {
		t.Errorf("without --geoip-dir: exit %d, %q", code, stderr.String())
	}
}

// Scenario (#4723): Core without --firewall-events takes no events, so the driver keeps them.
func TestACoreWithoutTheEventLogTakesNoFirewallEvents(t *testing.T) {
	c := startCore(t, scratchDir(t))
	c.initialize()
	wantError(t, c.post("FirewallEvents", eventsBody(t, "a-1", 0, blocked("198.51.100.1"))), 503, codeUnavailable)
	wantError(t, c.post("CheckListed", `{"rows": []}`), 503, codeUnavailable)
}
