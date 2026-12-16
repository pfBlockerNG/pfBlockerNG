package firewall

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func sample() Event {
	return Event{Time: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC), Rule: Rule{ID: "1770000001", List: "pfB_Top_v4", Side: Source},
		Action: Block, Interface: "em0", Direction: In, Protocol: Protocol{Number: 6, Name: "tcp"}, Source: netip.MustParseAddr("198.51.100.7"),
		Destination: netip.MustParseAddr("192.0.2.1"), Ports: &Ports{Source: 40000, Destination: 443}, TCPFlags: "S"}
}

func TestCheckTakesACompleteEvent(t *testing.T) {
	e := sample()
	if err := e.Check(); err != nil {
		t.Fatalf("a complete event is refused: %v", err)
	}
	e.Ports, e.TCPFlags, e.Protocol, e.Detail = nil, "", Protocol{Number: 1, Name: "icmp"}, []string{"request", "77"}
	if err := e.Check(); err != nil {
		t.Fatalf("an event without ports is refused: %v", err)
	}
}

func TestCheckRefusesWhatIsNoEvent(t *testing.T) {
	long := strings.Repeat("x", maxText+1)
	for name, edit := range map[string]func(*Event){
		"no time":              func(e *Event) { e.Time = time.Time{} },
		"no rule":              func(e *Event) { e.Rule.ID = "" },
		"no list":              func(e *Event) { e.Rule.List = "" },
		"unknown side":         func(e *Event) { e.Rule.Side = "left" },
		"unknown action":       func(e *Event) { e.Action = "reject" },
		"no interface":         func(e *Event) { e.Interface = "" },
		"unknown direction":    func(e *Event) { e.Direction = "up" },
		"no protocol name":     func(e *Event) { e.Protocol.Name = "" },
		"no source":            func(e *Event) { e.Source = netip.Addr{} },
		"no destination":       func(e *Event) { e.Destination = netip.Addr{} },
		"two address families": func(e *Event) { e.Source = netip.MustParseAddr("2001:db8::1") },
		"a long text":          func(e *Event) { e.Interface = long },
		"a control character":  func(e *Event) { e.TCPFlags = "S\n" },
		"a comma":              func(e *Event) { e.Interface = "em0,x" },
		"a quote":              func(e *Event) { e.Rule.List = `pfB_"x` },
		"three details":        func(e *Event) { e.Ports, e.Detail = nil, []string{"a", "b", "c"} },
		"a long detail":        func(e *Event) { e.Ports, e.Detail = nil, []string{long} },
		"ports and a detail":   func(e *Event) { e.Detail = []string{"a"} },
		"another's TCP flags":  func(e *Event) { e.Protocol = Protocol{Number: 17, Name: "udp"} },
		"a zoned address": func(e *Event) {
			e.Source, e.Destination = netip.MustParseAddr("fe80::1%em0"), netip.MustParseAddr("fe80::2")
		},
		"a zoned destination": func(e *Event) {
			e.Source, e.Destination = netip.MustParseAddr("fe80::2"), netip.MustParseAddr("fe80::1%em0")
		},
		"a time JSON has not": func(e *Event) { e.Time = e.Time.In(time.FixedZone("", 24*60*60)) },
	} {
		e := sample()
		edit(&e)
		if e.Check() == nil {
			t.Errorf("%s: taken as an event", name)
		}
	}
}

func TestTheSchemaIsTheDocumentedOne(t *testing.T) {
	b, err := json.Marshal(sample())
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"time":"2026-12-16T10:00:00Z","rule":{"id":"1770000001","list":"pfB_Top_v4","side":"source"},"action":"block",` +
		`"interface":"em0","direction":"in","protocol":{"number":6,"name":"tcp"},"source":"198.51.100.7","destination":"192.0.2.1",` +
		`"ports":{"source":40000,"destination":443},"tcpFlags":"S"}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}
