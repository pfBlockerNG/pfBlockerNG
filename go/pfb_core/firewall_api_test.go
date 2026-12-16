package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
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
	if row := lines("ip_block.log")[0]; !strings.Contains(row, ",US_v4,") || strings.Contains(row, "WAN") {
		t.Errorf("the row %q, want its country's list and no name of the interface", row)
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
	waitFor(t, has("dns_reply.log", "allowed.example"))
	for _, log := range []string{"dnsbl.log", "dns_reply.log"} {
		waitFor(t, has("unified.log", lines(log)[0]))
	}
}

// Scenario (#4724): without pfB-DNS the event log alone takes PlatformChanged; --firewall-events without the folders it works in is a
// usage error.
func TestFirewallEventsWithoutPfbDNS(t *testing.T) {
	dir := scratchDir(t)
	folders := []string{"--log-dir", filepath.Join(dir, "log"), "--db-dir", filepath.Join(dir, "db")}
	c := startCore(t, dir, append(folders, "--geoip-dir", filepath.Join(dir, "geoip"), "--firewall-events")...)
	wantJSON(t, c.post("PlatformChanged", `{}`), 200, `{}`)
	wantError(t, c.post("PlatformChanged", `{"x":1}`), 400, codeInvalidArgument, "x")

	var stderr strings.Builder
	args := coreArgs(scratchDir(t), "run", append(folders, "--firewall-events")...)
	if code := run(t.Context(), args, &stderr); code != 2 || !strings.Contains(stderr.String(), "--firewall-events needs --log-dir, --db-dir and --geoip-dir") {
		t.Errorf("without --geoip-dir: exit %d, %q", code, stderr.String())
	}
}

// Scenario (#4723): Core without --firewall-events, as it runs today, takes no events, so the driver keeps them.
func TestTheRunningCoreTakesNoFirewallEventsYet(t *testing.T) {
	c := startCore(t, scratchDir(t))
	c.initialize()
	wantError(t, c.post("FirewallEvents", eventsBody(t, "a-1", 0, blocked("198.51.100.1"))), 503, codeUnavailable)
}
