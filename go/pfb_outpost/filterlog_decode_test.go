package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// recordedRules are lines of `pfctl -vvsr` on pfSense CE 2.8.1, some of each kind.
const recordedRules = `@0 scrub from any to <vpn_networks:*> fragment no reassemble
  [ Evaluations: 3412      Packets: 1653      Bytes: 219348      States: 0     ]
@0 block drop in log quick inet from <crowdsec_v4:2> to any label "CrowdSec IPv4" label "descr=CrowdSec IPv4" ridentifier 177400401
  [ Evaluations: 3412      Packets: 0         Bytes: 0           States: 0     ]
  [ Inserted: uid 0 pid 41219 State Creations: 0     ]
@1 block drop out log quick inet from any to <crowdsec_v4:2> label "CrowdSec IPv4 out" label "descr=CrowdSec IPv4 out" ridentifier 177400402
@2 block drop in log quick inet6 from <crowdsec_v6:2> to any label "CrowdSec IPv6" label "descr=CrowdSec IPv6" ridentifier 177400601
@3 block drop out log quick inet6 from any to <crowdsec_v6> label "CrowdSec IPv6 out" label "descr=CrowdSec IPv6 out" ridentifier 177400602
@4 anchor "openvpn/*" all
@8 block drop in log inet all label "Default deny rule IPv4" ridentifier 1000000103
@54 block drop log quick from <snort2c:0> to any label "Block snort2c hosts" ridentifier 1000000118
@101 block return out inet from <OPT1__NETWORK:1> to any label "USER_RULE: Deny all from MGT" label "id:1782416890" ridentifier 1782416890
@112 match out log inet from any to <pfB_Rec_v4:3> label "USER_RULE: pfB_Rec_v4 auto rule" ridentifier 1770000001
@113 pass out log quick inet from any to <pfB_Rec_v4:3> flags S/SA keep state (if-bound) label "USER_RULE: pass" ridentifier 1770000002
@114 block return out log quick inet6 from any to <pfB_Rec_v6:1> label "USER_RULE: six" ridentifier 1770000003
@115 block drop in log quick on em0 inet from ! <pfB_Rec_v4:3> to 203.0.113.9 ridentifier 1770000004
@116 block drop in log quick inet from <crowdsec_v4:2> to any label "USER_RULE: mine" ridentifier 1782416999
@117 block drop in log quick inet from any to any label "USER_RULE: to <pfB_Rec_v4:3> ridentifier 5" ridentifier 1782417000
@118 block drop in log quick inet from <pfB_Rec_v4:3> to any label "USER_RULE: ridentifier 5" ridentifier 1770000005
`

// rigRules is a ruleTable over out, which the test may change, counting pfctl's runs.
func rigRules(t *testing.T, out *string, runs *int) *ruleTable {
	return &ruleTable{pfctl: func(_ context.Context, args ...string) ([]byte, error) {
		if got := strings.Join(args, " "); got != "-vvsr" {
			t.Errorf("pfctl %s, want pfctl -vvsr", got)
		}
		*runs++
		if *out == "" {
			return nil, errors.New("pfctl: /dev/pf: Device busy")
		}
		return []byte(*out), nil
	}}
}

var readAt = time.Date(2026, 12, 16, 9, 50, 0, 0, time.Local)

// at is a time of the recording's day.
func at(h, m, s int) time.Time { return time.Date(2026, 12, 16, h, m, s, 0, time.Local) }

func ev(when time.Time, id, list string, side firewall.Side, action firewall.Action, number uint8, name, src, dst string) firewall.Event {
	return firewall.Event{Time: when, Rule: firewall.Rule{ID: id, List: list, Side: side}, Action: action, Interface: "vtnet0", Direction: firewall.Out,
		Protocol: firewall.Protocol{Number: number, Name: name}, Source: netip.MustParseAddr(src), Destination: netip.MustParseAddr(dst)}
}

func withPorts(e firewall.Event, src, dst uint16, flags string) firewall.Event {
	e.Ports, e.TCPFlags = &firewall.Ports{Source: src, Destination: dst}, flags
	return e
}

func withDetail(e firewall.Event, detail ...string) firewall.Event { e.Detail = detail; return e }

// Scenario (#4723): lines recorded on pfSense CE 2.8.1 carry the fields the PHP daemon takes from them.
func TestRecordedLinesBecomeEvents(t *testing.T) {
	const lan, host, host6 = "192.168.89.15", "203.0.113.77", "fec0::be24:11ff:fe37:9cac"
	out, runs := recordedRules, 0
	r := rigRules(t, &out, &runs)
	for _, c := range []struct {
		line string
		want firewall.Event
	}{
		{"Dec 16 09:48:49 pfSense filterlog[74711]: 112,,,1770000001,vtnet0,match,unkn(%u),out,4,0x0,,64,0,0,DF,6,tcp,60,192.168.89.15,203.0.113.77,49786,443,0,S,311666910,,65228,,mss;nop;wscale;sackOK;TS",
			withPorts(ev(at(9, 48, 49), "1770000001", "pfB_Rec_v4", firewall.Destination, firewall.Match, 6, "tcp", lan, host), 49786, 443, "S")},
		{"Dec 16 09:48:50 pfSense filterlog[74711]: 113,,,1770000002,vtnet0,match,pass,out,4,0x0,,64,20356,0,none,17,udp,30,192.168.89.15,203.0.113.77,3116,5353,10",
			withPorts(ev(at(9, 48, 50), "1770000002", "pfB_Rec_v4", firewall.Destination, firewall.Permit, 17, "udp", lan, host), 3116, 5353, "")},
		{"Dec 16 09:48:52 pfSense filterlog[74711]: 1,,,177400402,vtnet0,match,block,out,4,0x0,,64,41969,0,none,1,icmp,84,192.168.89.15,192.0.2.10,request,15389,064",
			withDetail(ev(at(9, 48, 52), "177400402", "crowdsec_v4", firewall.Destination, firewall.Block, 1, "icmp", lan, "192.0.2.10"), "request", "15389")},
		{"Dec 16 09:48:56 pfSense filterlog[74711]: 114,,,1770000003,vtnet0,match,block,out,6,0x00,0x00000,64,ICMPv6,58,16,fec0::be24:11ff:fe37:9cac,2001:db8:77::7,",
			ev(at(9, 48, 56), "1770000003", "pfB_Rec_v6", firewall.Destination, firewall.Block, 58, "ICMPv6", host6, "2001:db8:77::7")},
		{"Dec 16 09:48:57 pfSense filterlog[74711]: 114,,,1770000003,vtnet0,match,block,out,6,0x00,0xfb885,64,TCP,6,40,fec0::be24:11ff:fe37:9cac,2001:db8:77::7,21227,443,0,S,2125448773,,65228,,mss;nop;wscale;sackOK;TS",
			withPorts(ev(at(9, 48, 57), "1770000003", "pfB_Rec_v6", firewall.Destination, firewall.Block, 6, "TCP", host6, "2001:db8:77::7"), 21227, 443, "S")},
		{"Dec 16 09:48:57 pfSense filterlog[74711]: 114,,,1770000003,vtnet0,match,block,out,6,0x00,0xe6206,64,UDP,17,10,fec0::be24:11ff:fe37:9cac,2001:db8:77::7,41798,5353,10",
			withPorts(ev(at(9, 48, 57), "1770000003", "pfB_Rec_v6", firewall.Destination, firewall.Block, 17, "UDP", host6, "2001:db8:77::7"), 41798, 5353, "")},
	} {
		got, ok := r.event(t.Context(), c.line, readAt)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s\ngot  %+v (%t)\nwant %+v", c.line, got, ok, c.want)
		}
	}
	if runs != 1 {
		t.Errorf("pfctl ran %d times for rules that did not change, want once", runs)
	}
}

// pfB-ZTA's rule is in an anchor, whose rules pfctl does not list: it is known by its tracker, and pf's rules are not read for it.
func TestMonitorsLinesBecomeEvents(t *testing.T) {
	out, runs := recordedRules, 0
	r := rigRules(t, &out, &runs)
	line := "Dec 16 09:48:49 pfSense filterlog[74711]: 112,6,userrules/pfb_zt,177400701,vtnet0,match,unkn(%u),in,4,0x0,,64,0,0,DF,6,tcp,60,192.168.89.15,203.0.113.77,49786,443,0,S,311666910,,65228,,mss"
	want := withPorts(ev(at(9, 48, 49), link.ZTAMonitorRule, "pfb_zta", firewall.Destination, firewall.Match, 6, "tcp", "192.168.89.15", "203.0.113.77"), 49786, 443, "S")
	want.Direction = firewall.In
	if got, ok := r.event(t.Context(), line, readAt); !ok || !reflect.DeepEqual(got, want) || runs != 0 {
		t.Errorf("got  %+v (%t), pfctl ran %d times\nwant %+v, and no run", got, ok, runs, want)
	}
	want.Rule.ID, want.Action = link.ZTAEnforceRule, firewall.Block
	if got, ok := r.event(t.Context(), strings.NewReplacer("177400701", "177400702", "unkn(%u)", "block").Replace(line), readAt); !ok || !reflect.DeepEqual(got, want) || runs != 0 {
		t.Errorf("Enforce: got  %+v (%t), pfctl ran %d times\nwant %+v, and no run", got, ok, runs, want)
	}
	if got, ok := r.event(t.Context(), strings.Replace(line, "unkn(%u)", "pass", 1), readAt); ok {
		t.Errorf("a rule of the user's with the same tracker is an event: %+v", got)
	}
}

const blockedTCP = "1,,,177400401,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,192.0.2.10,192.168.89.15,8435,443,0,S,1572756400,,65228,,mss"

// The RFC 5424 form is pfSense's other log format; the rest are forms pfSense documents and the recording has none of.
func TestOtherFormsOfALine(t *testing.T) {
	out, runs := recordedRules, 0
	r := rigRules(t, &out, &runs)
	in := withPorts(ev(at(9, 40, 1), "177400401", "crowdsec_v4", firewall.Source, firewall.Block, 6, "tcp", "192.0.2.10", "192.168.89.15"), 8435, 443, "S")
	in.Interface, in.Direction = "em0", firewall.In
	when := func(e firewall.Event, at time.Time) firewall.Event { e.Time = at; return e }
	esp := in
	esp.Protocol, esp.Ports, esp.TCPFlags, esp.Detail = firewall.Protocol{Number: 50, Name: "esp"}, nil, "", []string{"datalength=40", ""}
	not := in
	not.Rule, not.Destination = firewall.Rule{ID: "1770000004", List: "pfB_Rec_v4", Side: firewall.Source}, netip.MustParseAddr("203.0.113.9")
	noCount := withPorts(ev(at(9, 40, 1), "177400602", "crowdsec_v6", firewall.Destination, firewall.Block, 6, "TCP", "2001:db8::1", "2001:db8::2"), 8435, 443, "S")
	noCount.Interface, noCount.Direction = "em0", firewall.In
	described := in
	described.Rule = firewall.Rule{ID: "1770000005", List: "pfB_Rec_v4", Side: firewall.Source}
	for name, c := range map[string]struct {
		line string
		want firewall.Event
	}{
		"a description with a tracker in it": {"Dec 16 09:40:01 pfSense filterlog[1]: " + strings.Replace(blockedTCP, "177400401", "1770000005", 1), described},
		"RFC 5424": {"<134>1 2026-12-16T09:40:01.250000+02:00 pfSense.home.arpa filterlog 68428 - - " + blockedTCP,
			when(in, time.Date(2026, 12, 16, 7, 40, 1, 250e6, time.UTC))},
		"a one-digit day":   {"Dec  6 09:40:01 pfSense filterlog[1]: " + blockedTCP, when(in, time.Date(2026, 12, 6, 9, 40, 1, 0, time.Local))},
		"a carriage return": {"Dec 16 09:40:01 pfSense filterlog[1]: " + blockedTCP + "\r", in},
		"a table without a count": {"Dec 16 09:40:01 pfSense filterlog[1]: " + strings.NewReplacer("177400401", "177400602", ",in,4,0x0,,64,0,0,DF,6,tcp,60,", ",in,6,0x00,0x00000,64,TCP,6,60,",
			"192.0.2.10", "2001:db8::1", "192.168.89.15", "2001:db8::2").Replace(blockedTCP), noCount},
		"an unreadable time":    {"Dez 16 09:40:01 pfSense filterlog[1]: " + blockedTCP, when(in, readAt)},
		"a protocol sans ports": {"Dec 16 09:40:01 pfSense filterlog[1]: 1,,,177400401,em0,match,block,in,4,0x0,,64,0,0,DF,50,esp,60,192.0.2.10,192.168.89.15,datalength=40", esp},
		"a negated list":        {"Dec 16 09:40:01 pfSense filterlog[1]: " + strings.NewReplacer("177400401", "1770000004", "192.168.89.15", "203.0.113.9").Replace(blockedTCP), not},
	} {
		got, ok := r.event(t.Context(), c.line, readAt)
		if !ok || !got.Time.Equal(c.want.Time) {
			t.Errorf("%s: got time %v (%t), want %v", name, got.Time, ok, c.want.Time)
		}
		got.Time = c.want.Time
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\ngot  %+v\nwant %+v", name, got, c.want)
		}
	}
}

// The BSD form has no year: a date more than 6 hours ahead of the clock is last year's.
func TestALineOfLastYearKeepsItsYear(t *testing.T) {
	out, runs := recordedRules, 0
	r := rigRules(t, &out, &runs)
	newYear := time.Date(2027, 1, 1, 0, 0, 3, 0, time.Local)
	for stamp, want := range map[string]time.Time{
		"Dec 31 23:59:59": time.Date(2026, 12, 31, 23, 59, 59, 0, time.Local),
		"Jan  1 00:00:02": time.Date(2027, 1, 1, 0, 0, 2, 0, time.Local),
		"Jan  1 05:00:00": time.Date(2027, 1, 1, 5, 0, 0, 0, time.Local), // the clock was set back
	} {
		if got, ok := r.event(t.Context(), stamp+" pfSense filterlog[1]: "+blockedTCP, newYear); !ok || !got.Time.Equal(want) {
			t.Errorf("%s: got %v (%t), want %v", stamp, got.Time, ok, want)
		}
	}
}

// Scenario (#4723): a malformed or truncated line, or one of a rule that is not pfBlockerNG's, makes no event.
func TestLinesThatMakeNoEvent(t *testing.T) {
	out, runs := recordedRules, 0
	r := rigRules(t, &out, &runs)
	const head = "Dec 16 09:40:01 pfSense filterlog[1]: "
	good := head + blockedTCP
	if _, ok := r.event(t.Context(), good, readAt); !ok {
		t.Fatal("the line the cases are made from makes no event")
	}
	edit := func(old, with string) string { return strings.Replace(good, old, with, 1) }
	for name, line := range map[string]string{
		"nothing":                          "",
		"newsyslog's line":                 "Dec 16 09:40:47 pfSense newsyslog[12376]: logfile turned over due to size>500K",
		"another program":                  edit("filterlog", "sshd"),
		"no fields":                        head,
		"cut within the fields":            head + "1,,,177400401,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,192.0.2.10",
		"a cut address":                    head + "1,,,177400401,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,192.0.2.10,192.168.",
		"no tracker":                       edit("177400401", ""),
		"tracker 0":                        edit("177400401", "0"),
		"a tracker pf does not have":       edit("177400401", "4242"),
		"another action than the rule's":   edit(",block,", ",pass,"),
		"an unknown action":                edit(",block,", ",nat,"),
		"an unknown IP version":            edit(",in,4,", ",in,5,"),
		"the wrong IP version":             edit(",in,4,", ",in,6,"),
		"an unknown direction":             edit(",in,4,", ",up,4,"),
		"no address":                       edit("192.0.2.10", "nowhere"),
		"a protocol number out of range":   edit(",6,tcp,", ",600,tcp,"),
		"pfSense's own rule":               edit("177400401", "1000000103"),
		"a user's rule":                    edit("177400401", "1782416890"),
		"a user's rule on our table":       edit("177400401", "1782416999"),
		"a user's rule describing a table": edit("177400401", "1782417000"),
		"a number within a description":    edit("177400401", "5"),
	} {
		if got, ok := r.event(t.Context(), line, readAt); ok {
			t.Errorf("%s: made the event %+v", name, got)
		}
	}
}

// Scenario (#4723): an unknown tracker reads pf's rules again, once, so a new rule's lines are recognised.
func TestNewRulesAreRecognised(t *testing.T) {
	const line = "Dec 16 09:40:01 pfSense filterlog[1]: 9,,,1770009999,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,192.0.2.10,192.168.89.15,8435,443,0,S"
	out, runs := recordedRules, 0
	r := rigRules(t, &out, &runs)
	if _, ok := r.event(t.Context(), "Dec 16 09:40:01 pfSense filterlog[1]: "+blockedTCP, readAt); !ok || runs != 1 {
		t.Fatalf("the first line: event %t after %d reads, want one read", ok, runs)
	}
	out += "@118 block drop in log quick inet from <pfB_New_v4:9> to any label \"USER_RULE: pfB_New_v4\" ridentifier 1770009999\n"
	got, ok := r.event(t.Context(), line, readAt)
	if !ok || got.Rule != (firewall.Rule{ID: "1770009999", List: "pfB_New_v4", Side: firewall.Source}) || runs != 2 {
		t.Errorf("the new rule's line: %+v (%t) after %d reads, want pfB_New_v4 after 2", got.Rule, ok, runs)
	}
	for range 3 {
		for _, id := range []string{"4242", "4343"} {
			if _, ok := r.event(t.Context(), strings.Replace(line, "1770009999", id, 1), readAt); ok {
				t.Errorf("tracker %s, which pf does not have, made an event", id)
			}
		}
	}
	if runs != 4 {
		t.Errorf("pf's rules were read %d times, want one more for each of the two unknown trackers", runs)
	}
}

// Scenario (#4723): after a filter reload a tracker seen before is looked up anew: pf may have it now, or on another list.
func TestAReloadForgetsWhatTheRulesWere(t *testing.T) {
	const head, unknown = "Dec 16 09:40:01 pfSense filterlog[1]: ", "1770009999"
	mine := head + strings.Replace(blockedTCP, "177400401", unknown, 1)
	out, runs := recordedRules, 0
	r := rigRules(t, &out, &runs)
	if _, ok := r.event(t.Context(), mine, readAt); ok {
		t.Fatal("a tracker pf does not have made an event")
	}
	for _, list := range []string{"pfB_One_v4", "pfB_Two_v4"} {
		out = "@1 block drop in log quick inet from <" + list + ":9> to any ridentifier " + unknown + "\n"
		r.reloaded()
		if got, ok := r.event(t.Context(), mine, readAt); !ok || got.Rule.List != list {
			t.Errorf("after the reload: list %q (%t), want %s", got.Rule.List, ok, list)
		}
	}
}

// A pfctl that fails is asked once a step, whatever the lines; the rules read before stand until it answers.
func TestAFailedReadOfTheRulesIsTriedAgainInTheNextStep(t *testing.T) {
	const head = "Dec 16 09:40:01 pfSense filterlog[1]: "
	out, runs := "", 0
	r := rigRules(t, &out, &runs)
	for range 3 {
		if _, ok := r.event(t.Context(), head+blockedTCP, readAt); ok {
			t.Fatal("made an event without rules")
		}
	}
	if runs != 1 || r.failed == nil {
		t.Errorf("pfctl ran %d times in one step, want once (its error: %v)", runs, r.failed)
	}
	out, r.failed = recordedRules, nil
	if _, ok := r.event(t.Context(), head+blockedTCP, readAt); !ok {
		t.Error("the line of the step after pfctl's failure makes no event")
	}
	r.reloaded()
	out = ""
	if _, ok := r.event(t.Context(), head+blockedTCP, readAt); !ok || r.failed == nil {
		t.Errorf("a failed read after a reload dropped the rules known before (its error: %v)", r.failed)
	}
	out, r.failed = strings.ReplaceAll(recordedRules, "crowdsec_v4", "pfB_Moved_v4"), nil
	if got, ok := r.event(t.Context(), head+blockedTCP, readAt); !ok || got.Rule.List != "pfB_Moved_v4" {
		t.Errorf("after the failed read the reload is forgotten: list %q (%t)", got.Rule.List, ok)
	}
}

// A reload while pfctl runs may have changed the rules it read: they are read once more.
func TestAReloadDuringTheReadIsNotForgotten(t *testing.T) {
	out, runs := recordedRules, 0
	r := rigRules(t, &out, &runs)
	read := r.pfctl
	r.pfctl = func(ctx context.Context, args ...string) ([]byte, error) {
		if runs == 1 { // the second read is under way
			r.reloaded()
		}
		return read(ctx, args...)
	}
	r.reloaded()
	for range 4 {
		if _, ok := r.event(t.Context(), "Dec 16 09:40:01 pfSense filterlog[1]: "+blockedTCP, readAt); !ok {
			t.Fatal("the line makes no event")
		}
		if runs == 1 {
			r.reloaded() // has the next line start the second read
		}
	}
	if runs != 3 {
		t.Errorf("pfctl ran %d times, want 3: first, after the reload, after the one during that read", runs)
	}
}

// Scenario (#4724): the events that Core's log rows are tested with are the ones this decoder makes of the firewall's log, which the
// PHP daemon's rows were recorded from.
func TestTheCorpusLinesBecomeItsEvents(t *testing.T) {
	raw, err := os.ReadFile("../../tests/core/fixtures/firewall_events_corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Rules []string
		Steps []struct {
			What, Line string
			Event      *firewall.Event
		}
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	out, runs, events := strings.Join(corpus.Rules, "\n")+"\n", 0, 0
	r := rigRules(t, &out, &runs)
	for _, s := range corpus.Steps {
		if s.Event == nil {
			continue
		}
		events++
		got, ok := r.event(t.Context(), s.Line, readAt)
		same := got.Time.Equal(s.Event.Time)
		got.Time = s.Event.Time
		if !ok || !same || !reflect.DeepEqual(got, *s.Event) {
			t.Errorf("%s: %s\ngot  %+v (%t, its time %t)\nwant %+v", s.What, s.Line, got, ok, same, *s.Event)
		}
	}
	if events == 0 {
		t.Error("the corpus has no event")
	}
}
