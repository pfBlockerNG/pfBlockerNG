package main

import (
	"maps"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// controlOn is the dns settings with DNSBL Control on, and over on top.
func controlOn(over map[string]any) map[string]any {
	values := map[string]any{"control": true}
	maps.Copy(values, over)
	return values
}

// bypassListed is the dns settings' Group Policy list holding the tests' client, 127.0.0.1.
var bypassListed = map[string]any{"groupPolicy": true, "groupPolicyBypassList": []any{map[string]any{"cidr": "127.0.0.1"}}}

// controlCommand is one DNSBL Control call that succeeds.
type controlCommand struct{ method, params string }

func (h *dnsHost) commands(live string, commands []controlCommand) {
	h.t.Helper()
	for _, c := range commands {
		if got := h.control(c.method, c.params); got.status != 200 || !strings.Contains(string(got.body), `"live":`+live) {
			h.t.Errorf("%s%s = %d %s; want 200 with live %s", c.method, c.params, got.status, got.body, live)
		}
	}
}

// moved has pfB-DNS restart inside Core on another port, as it does for an interface address that comes or goes.
func (h *dnsHost) moved() {
	h.t.Helper()
	before := h.addr
	writeFacts(h.t, h.adapter, freeport.Get(h.t), fakeResolver(h.t), nil)
	h.reconfigure()
	if h.addr = lastListener(h.t, h.runningCore); h.addr == before {
		h.t.Fatalf("STUCK/ENVIRONMENT: pfB-DNS still serves on %s: it did not restart", before)
	}
}

// Scenario (#4584): a DNSBL Control command sent while pfB-DNS serves nothing is accepted and held, and the first query pfB-DNS
// answers sees it.
// Given DNSBL Control on and pfB-DNS off,
// When commands are sent and pfB-DNS is then turned on,
// Then each is accepted as not live yet, and the first query for a listed name is answered as they leave the DNSBL.
func TestAControlCommandSentBeforePfbDNSServesIsInEffectForTheFirstQuery(t *testing.T) {
	for _, c := range []struct {
		name     string
		dns      map[string]any
		commands []controlCommand
		blocked  bool
	}{
		{"disable", nil, []controlCommand{{"DNSBLDisable", ``}}, false},
		{"disable for a time", nil, []controlCommand{{"DNSBLDisable", `,"seconds":3600`}}, false},
		{"bypass", nil, []controlCommand{{"AddBypass", `,"ip":"127.0.0.1"`}}, false},
		{"bypass for a time", nil, []controlCommand{{"AddBypass", `,"ip":"127.0.0.1","seconds":3600`}}, false},
		{"bypass of another client", nil, []controlCommand{{"AddBypass", `,"ip":"127.0.0.2"`}}, true},
		{"disable cancelled", nil, []controlCommand{{"DNSBLDisable", `,"seconds":3600`}, {"DNSBLEnable", ``}}, true},
		{"bypass cancelled", nil, []controlCommand{{"AddBypass", `,"ip":"127.0.0.1","seconds":3600`}, {"RemoveBypass", `,"ip":"127.0.0.1"`}}, true},
		{"bypass of the settings removed", bypassListed, []controlCommand{{"RemoveBypass", `,"ip":"127.0.0.1"`}}, true},
		{"bypass given again", nil, []controlCommand{{"AddBypass", `,"ip":"127.0.0.1","seconds":3600`}, {"RemoveBypass", `,"ip":"127.0.0.1"`},
			{"AddBypass", `,"ip":"127.0.0.1","seconds":60`}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := scratchDir(t)
			writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
			off := controlOn(c.dns)
			off["pfbDnsEnabled"] = false
			h := startDNSCoreOff(t, dir, off, nil)
			h.reconfigure()
			if st := h.dnsStatus(); st.Outcome.State != "stopped" {
				t.Fatalf("before: outcome %+v, want pfB-DNS stopped", st.Outcome)
			}

			h.commands("false", c.commands)
			h.adapter.reply(dnsReadReply(t, 2, controlOn(c.dns), nil))
			h.reconfigure()
			h.addr = lastListener(t, h.runningCore)

			if got := h.blocked("blocked-a.example"); got != c.blocked {
				t.Errorf("the first query: blocked %t, want %t", got, c.blocked)
			}
		})
	}
}

// Scenario (#4584): what DNSBL Control changed stays in effect when pfB-DNS restarts inside Core, when its other settings change,
// and when an Update brings a new snapshot; none of them brings back what a later command ended.
// Given DNSBL Control on, pfB-DNS serving, and commands applied,
// When pfB-DNS restarts, is given changed settings, or loads a new snapshot,
// Then a listed name is answered as the commands left it.
func TestAControlChangeOutlivesARestartASettingsChangeAndAnUpdate(t *testing.T) {
	events := map[string]func(t *testing.T, h *dnsHost, dns map[string]any){
		"restart": func(_ *testing.T, h *dnsHost, _ map[string]any) { h.moved() },
		"settings change": func(t *testing.T, h *dnsHost, dns map[string]any) {
			changed := controlOn(dns)
			changed["noAaaa"], changed["noAaaaList"] = true, []any{map[string]any{"domain": "v6.example"}}
			h.adapter.reply(dnsReadReply(t, 2, changed, nil))
			h.reconfigure()
			h.from = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}                                     // a client without a bypass: one that has it gets its IPv6 addresses
			waitFor(t, func() bool { return len(h.ask("v6.example", dnsmessage.TypeAAAA)) == 0 }) // the decider serves the new settings
			h.from = nil
		},
		"update": func(t *testing.T, h *dnsHost, _ map[string]any) {
			writeSnapshot(t, h.snapshot, blockingSet("blocked-a.example", "new.example"))
			wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
			h.waitFinished("manual")
			// the entry count is the new snapshot's once it is swapped in, whether or not the DNSBL blocks
			waitFor(t, func() bool { return h.dnsStatus().DNSBL.Entries == 2 })
		},
	}
	for event, happen := range events {
		for _, c := range []struct {
			name          string
			dns           map[string]any
			commands      []controlCommand
			before, after bool // blocked before the commands, and after them
		}{
			{"disable", nil, []controlCommand{{"DNSBLDisable", ``}}, true, false},
			{"disable for a time", nil, []controlCommand{{"DNSBLDisable", `,"seconds":3600`}}, true, false},
			{"bypass", nil, []controlCommand{{"AddBypass", `,"ip":"127.0.0.1"`}}, true, false},
			{"bypass for a time", nil, []controlCommand{{"AddBypass", `,"ip":"127.0.0.1","seconds":3600`}}, true, false},
			{"bypass of the settings removed", bypassListed, []controlCommand{{"RemoveBypass", `,"ip":"127.0.0.1"`}}, false, true},
			{"disable ended by enable", nil, []controlCommand{{"DNSBLDisable", ``}, {"DNSBLEnable", ``}}, true, true},
			{"bypass ended by remove", nil, []controlCommand{{"AddBypass", `,"ip":"127.0.0.1"`}, {"RemoveBypass", `,"ip":"127.0.0.1"`}}, true, true},
		} {
			t.Run(event+"/"+c.name, func(t *testing.T) {
				holdQuarters(t)
				f := newFakeUpdate(t)
				f.release()
				dir := scratchDir(t)
				writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
				h := startDNSCore(t, dir, controlOn(c.dns), "--update-cmd", f.path)
				h.reconfigure()
				if got := h.blocked("blocked-a.example"); got != c.before {
					t.Fatalf("before: blocked %t, want %t", got, c.before)
				}
				h.commands("true", c.commands)
				if got := h.blocked("blocked-a.example"); got != c.after {
					t.Fatalf("after the commands: blocked %t, want %t", got, c.after)
				}

				happen(t, h, c.dns)

				if got := h.blocked("blocked-a.example"); got != c.after {
					t.Errorf("after the %s: blocked %t, want %t as the commands left it", event, got, c.after)
				}
			})
		}
	}
}

// Scenario (#4584): a timed disable ends by itself also after a restart.
func TestATimedDisableEndsAfterARestart(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, controlOn(nil))
	if got := h.control("DNSBLDisable", `,"seconds":1`); got.status != 200 {
		t.Fatalf("DNSBLDisable = %d %s", got.status, got.body)
	}
	h.moved()
	waitFor(t, func() bool { return h.blocked("blocked-a.example") })
}

// Scenario (#4584): the refusals are the same while pfB-DNS serves nothing as while it serves.
// Given pfB-DNS off or serving,
// When a command is sent with DNSBL Control off, or a second timed command of one kind while the first still runs,
// Then each is a conflict with the same message, and the second timed command changes nothing.
func TestAControlCommandIsRefusedTheSameWhetherPfbDNSServesOrNot(t *testing.T) {
	for _, serving := range []bool{true, false} {
		t.Run("serving "+strconv.FormatBool(serving), func(t *testing.T) {
			core := func(t *testing.T, control bool) *dnsHost {
				dir := scratchDir(t)
				writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
				h := startDNSCoreOff(t, dir, map[string]any{"control": control, "pfbDnsEnabled": serving}, nil)
				h.reconfigure()
				return h
			}
			t.Run("control off", func(t *testing.T) {
				h := core(t, false)
				for _, c := range []controlCommand{{"DNSBLDisable", ``}, {"DNSBLEnable", ``}, {"AddBypass", `,"ip":"127.0.0.1"`}, {"RemoveBypass", `,"ip":"127.0.0.1"`}} {
					got := h.control(c.method, c.params)
					if got.status != 409 || !strings.Contains(string(got.body), `"message":"DNSBL Control is off in the DNSBL settings"`) {
						t.Errorf("%s = %d %s, want 409: DNSBL Control is off", c.method, got.status, got.body)
					}
				}
			})
			t.Run("still running", func(t *testing.T) {
				h := core(t, true)
				// the timed disable still runs after an enable; a removal ends a timed bypass
				h.commands(strconv.FormatBool(serving), []controlCommand{{"DNSBLDisable", `,"seconds":3600`}, {"DNSBLEnable", ``},
					{"AddBypass", `,"ip":"127.0.0.1","seconds":3600`}})
				for _, c := range []controlCommand{{"DNSBLDisable", `,"seconds":60`}, {"AddBypass", `,"ip":"127.0.0.1","seconds":60`}} {
					got := h.control(c.method, c.params)
					if got.status != 409 || !strings.Contains(string(got.body), "Previous call still in progress") {
						t.Errorf("a second timed %s = %d %s, want 409: still in progress", c.method, got.status, got.body)
					}
				}
				h.commands(strconv.FormatBool(serving), []controlCommand{{"RemoveBypass", `,"ip":"127.0.0.1"`}})
				if !serving {
					h.adapter.reply(dnsReadReply(t, 2, controlOn(nil), nil))
					h.reconfigure()
				}
				h.addr = lastListener(t, h.runningCore)
				if !h.blocked("blocked-a.example") {
					t.Error("a refused command changed the DNSBL: blocked-a.example is not blocked")
				}
			})
			t.Run("invalid", func(t *testing.T) {
				if got := core(t, true).control("AddBypass", `,"ip":"999.1.1.1"`); got.status != 400 {
					t.Errorf("AddBypass of no address = %d %s, want 400", got.status, got.body)
				}
			})
		})
	}
}

// saves has Core read and serve each of the dns settings in turn, as that many saves of the page do.
func (h *dnsHost) saves(all ...map[string]any) {
	h.t.Helper()
	for _, dns := range all {
		h.adapter.reply(dnsReadReply(h.t, uint64(h.seq.Add(1))+1, dns, nil))
		h.reconfigure()
		h.reconfigure() // the worker takes one notice at a time: with the second applied, all the first changed is served
	}
}

// Scenario (#4584): a save that changes what a held command rests on wins over it: DNSBL Control turned off clears all that is held,
// its running times included, and a changed membership of one address in the settings' Group Policy list drops the command held for it.
// Given DNSBL Control on, pfB-DNS serving or off, and commands held,
// When the dns settings are saved,
// Then a listed name is answered as the settings have it, and a save that leaves the address as it was keeps the command.
func TestASaveThatChangesWhatAHeldCommandRestsOnWinsOverIt(t *testing.T) {
	plain, listed := controlOn(nil), controlOn(bypassListed)
	otherListed := controlOn(map[string]any{"groupPolicy": true, "groupPolicyBypassList": []any{map[string]any{"cidr": "192.0.2.7"}}})
	controlOff := map[string]any{}
	add, addTimed, remove := controlCommand{"AddBypass", `,"ip":"127.0.0.1"`}, controlCommand{"AddBypass", `,"ip":"127.0.0.1","seconds":3600`},
		controlCommand{"RemoveBypass", `,"ip":"127.0.0.1"`}
	disable, disableTimed := controlCommand{"DNSBLDisable", ``}, controlCommand{"DNSBLDisable", `,"seconds":3600`}
	for _, c := range []struct {
		name     string
		start    map[string]any
		commands []controlCommand
		saves    []map[string]any
		then     []controlCommand // accepted after the saves
		blocked  bool
	}{
		{"control off and on ends a disable", plain, []controlCommand{disable}, []map[string]any{controlOff, plain}, nil, true},
		{"control off and on ends a bypass", plain, []controlCommand{add}, []map[string]any{controlOff, plain}, nil, true},
		{"control off and on gives a removed bypass back", listed, []controlCommand{remove}, []map[string]any{controlOff, listed}, nil, false},
		{"control off and on ends the running times", plain, []controlCommand{disableTimed, addTimed}, []map[string]any{controlOff, plain},
			[]controlCommand{disableTimed, {"DNSBLEnable", ``}, addTimed, remove}, true},
		{"the list takes a removed address in", plain, []controlCommand{add, remove}, []map[string]any{listed}, nil, false},
		{"the list drops a removed address and takes it in again", listed, []controlCommand{remove}, []map[string]any{plain, listed}, nil, false},
		{"the list drops a bypassed address", listed, []controlCommand{add}, []map[string]any{plain}, nil, true},
		{"the list takes a bypassed address in and drops it", plain, []controlCommand{addTimed}, []map[string]any{listed, plain}, nil, true},
		{"the list takes in an address bypassed for a time", plain, []controlCommand{addTimed}, []map[string]any{listed},
			[]controlCommand{addTimed}, false},
		{"another address changes", plain, []controlCommand{add}, []map[string]any{otherListed}, nil, false},
	} {
		for _, serving := range []bool{true, false} {
			t.Run(c.name+"/serving "+strconv.FormatBool(serving), func(t *testing.T) {
				with := func(dns map[string]any) map[string]any {
					values := map[string]any{"pfbDnsEnabled": serving}
					maps.Copy(values, dns)
					return values
				}
				dir := scratchDir(t)
				writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
				h := startDNSCoreOff(t, dir, with(c.start), nil)
				h.reconfigure()
				h.commands(strconv.FormatBool(serving), c.commands)
				for _, s := range c.saves {
					h.saves(with(s))
				}
				h.commands(strconv.FormatBool(serving), c.then)
				if !serving {
					h.saves(c.saves[len(c.saves)-1]) // turns pfB-DNS on
				}
				h.addr = lastListener(t, h.runningCore)
				if got := h.blocked("blocked-a.example"); got != c.blocked {
					t.Errorf("after the save: blocked %t, want %t", got, c.blocked)
				}
			})
		}
	}
}
