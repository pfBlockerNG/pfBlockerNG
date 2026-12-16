package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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

// Scenario (#4723): Core as it runs today has no consumer and takes no events, so the driver keeps them.
func TestTheRunningCoreTakesNoFirewallEventsYet(t *testing.T) {
	c := startCore(t, scratchDir(t))
	c.initialize()
	wantError(t, c.post("FirewallEvents", eventsBody(t, "a-1", 0, blocked("198.51.100.1"))), 503, codeUnavailable)
}
