package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/pinhole"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

const ztaFacts = `{"interfaces":{"lan":{"state":"up","device":"em1","internal":true,"addresses":["192.0.2.1"]},"opt1":{"state":"down","device":"em2.20"},"opt2":{"state":"up","device":"em1","internal":true},
	"wan":{"state":"up","device":"em4"},"opt3":{"state":"up","device":"em3","internal":true,"bridged":true},"tun":{"state":"up"}}}`

// Scenario (#5744): the protected interfaces are the setting's tokens as the devices the firewall knows them by, in one order. One the
// platform does not know, or gives no device, is left out with a warning; and nothing is protected while pfB-DNS serves nothing. The networks
// of the interfaces without a gateway, and the members of the alias, are never denied. Clients on another interface are not protected, but on
// one of a bridge that is not known.
func TestWhatTheSettingsProtect(t *testing.T) {
	f := factsOf(t, ztaFacts)
	aliases := map[string][]netip.Prefix{"Cameras": {netip.MustParsePrefix("203.0.113.9/24"), netip.MustParsePrefix("::ffff:198.51.100.0/120"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("203.0.113.0/24")}, "Empty": {}}
	for name, c := range map[string]struct {
		mode, stored, alias   string
		want, internal, other string
		to                    string
		warned                string
	}{
		"none":                       {"monitor", "", "Cameras", "", "", "", "", ""},
		"off, a policy can say else": {"off", "opt1,opt9", "Gone", "em2.20", "em1 em3", "em1 em4", "", "opt9"},
		"enforced":                   {"enforce", "lan", "", "em1", "em1 em3", "em2.20 em4", "", ""},
		"two":                        {"monitor", "opt1, lan", "", "em1 em2.20", "em1 em3", "em4", "", ""},
		"two tokens of one device":   {"tag", "lan opt2", "Cameras", "em1", "em1 em3", "em2.20 em4", "192.0.2.0/24 203.0.113.0/24", ""},
		"unknown and without a one":  {"tag", "opt9,lan,tun", "Empty", "em1", "em1 em3", "em2.20 em4", "", "opt9, tun"},
		"an alias that is gone":      {"tag", "lan", "Gone", "em1", "em1 em3", "em2.20 em4", "", "Gone"},
	} {
		got, warnings := f.protection(pfbdnsValues(map[string]any{"ztaMode": c.mode, "ztaInterfaces": c.stored, "ztaExempt": c.alias}), aliases)
		var to []string
		for _, p := range got.ExemptTo {
			to = append(to, p.String())
		}
		warning := strings.Join(warnings, "; ")
		if a := strings.Join(got.InternalAddresses, " "); c.want != "" && a != "192.0.2.1" || c.want == "" && a != "" { // a change of them is a change of what is protected
			t.Errorf("%s: the internal interfaces have the addresses %q", name, a)
		}
		if strings.Join(got.Interfaces, " ") != c.want || strings.Join(got.Internal, " ") != c.internal || strings.Join(got.Unprotected, " ") != c.other || strings.Join(to, " ") != c.to ||
			(warning != "") != (c.warned != "") || !strings.Contains(warning, c.warned) {
			t.Errorf("%s: %q protects %+v with the warning %q; want %+v", name, c.stored, got, warning, c)
		}
	}
}

// Scenario (#5744): the clients that pfB-DNS permits every domain are exempt: those of a Group Policy that bypasses all, while its Schedule has
// it apply and at each address that a User's MAC address has, and one that an administrator bypasses, until that ends.
func TestWhomPfbDNSBypassesIsExempt(t *testing.T) {
	// a clock that starts at a full minute: the look that a Schedule has once a minute comes after this test gave up waiting
	started, day := time.Now(), time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	var ahead atomic.Int64
	oldNow := clockNow
	t.Cleanup(func() { clockNow = oldNow })
	clockNow = func() time.Time { return day.Add(time.Duration(ahead.Load()) + time.Since(started)) }
	at := func(d time.Duration) { ahead.Store(int64(d - time.Since(started))) }
	at(12 * time.Hour)
	r := newClientsRigOf(t, loadedAliases(consoles), loadedSchedules(map[string][]platform.ScheduleRange{"Work": {{Hour: "9:00-17:00"}}}),
		map[string]any{"ztaMode": "tag", "ztaInterfaces": "lan"})
	exempt := func(when string, want ...string) {
		t.Helper()
		t.Logf("%s: want %v", when, want)
		defer func() {
			if c := r.replaced.Load(); t.Failed() && c != nil {
				t.Logf("got %v", c.ExemptFrom)
			}
		}()
		waitFor(t, func() bool {
			c := r.replaced.Load()
			if c == nil || len(c.Interfaces) == 0 {
				return false
			}
			var got []string
			for _, p := range c.ExemptFrom {
				got = append(got, p.String())
			}
			return slices.Equal(got, want)
		})
	}
	exempt("no policy")
	if err := r.save(strings.ReplaceAll(clientPolicies, `"deny":[{"domain":"bad.example"}]`, `"bypassAll":true`)); err != nil {
		t.Fatal(err)
	}
	r.layers = []decider.Layer{{ID: "p.kids", Bypass: true}, {ID: "p.lan", Bypass: true}}
	r.update()
	exempt("the policies, with the address of the Kid's phone, which has asked nothing", "192.0.2.8/32", "198.51.100.0/24", "203.0.113.8/30")
	at(17*time.Hour - 200*time.Millisecond)
	r.h.tell(func(w *wants) { w.exempt = true }) // the worker sees the new time, and then the end of the Schedule by itself
	exempt("outside the Schedule", "198.51.100.0/24")
	if err := r.save(`{"dns":{"control":true}}`); err != nil {
		t.Fatal(err)
	}
	bypass := func(serves bool, seconds ...string) {
		t.Helper()
		if applied, live, text, err := r.h.gateway.Control(append([]string{"addbypass", "192.0.2.77"}, seconds...)...); !applied || live != serves || err != nil {
			t.Fatalf("addbypass: %v %v %q %v", applied, live, text, err)
		}
	}
	bypass(true)
	exempt("a bypass", "192.0.2.77/32", "198.51.100.0/24")
	bypass(true, "1")
	exempt("and its end", "198.51.100.0/24")

	r.layers = nil // without a policy, only the bypass has the worker look again
	r.update()
	bypass(true)
	exempt("a bypass, before pfB-DNS stops", "192.0.2.77/32")
	r.h.gateway.Stop()
	r.h.tell(func(w *wants) { w.exempt = true })
	r.settled()
	if want := []netip.Prefix{netip.MustParsePrefix("192.0.2.77/32")}; !slices.Equal(r.h.bypass.List, want) {
		t.Fatalf("once pfB-DNS has stopped, %v is bypassed; want %v", r.h.bypass.List, want)
	}
	bypass(false, "1")
	at(18*time.Hour - 1500*time.Millisecond)
	r.h.tell(func(w *wants) { w.exempt = true }) // the worker looks now, and by itself at the full minute: the bypass is over then
	exempt("and its end while pfB-DNS does not serve")
	bypass(false)
	at(19*time.Hour - 200*time.Millisecond)
	r.h.tell(func(w *wants) { w.exempt = true })
	exempt("and one that begins then", "192.0.2.77/32")
	if err := r.save(`{"policy/dnsbl":{"enabled":false}}`); err != nil {
		t.Fatal(err)
	}
	exempt("but not with DNSBL off")
}

// Scenario (#5744): each client has the mode of its first Group Policy that sets one, and the mode of DNS > General without one: also when that is
// off. Bypass all is off at its place in the order, and ends what later policies say. Exempt destinations are those of the policy's own clients. A
// policy that decides nothing of DNSBL applies too; its Schedule counts, and so does the Update that brings it.
func TestAGroupPolicySetsTheModeOfItsClients(t *testing.T) {
	started, day := time.Now(), time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	var ahead atomic.Int64
	oldNow := clockNow
	t.Cleanup(func() { clockNow = oldNow })
	clockNow = func() time.Time { return day.Add(time.Duration(ahead.Load()) + time.Since(started)) }
	at := func(d time.Duration) { ahead.Store(int64(d - time.Since(started))) }
	at(12 * time.Hour)
	aliases := map[string][]netip.Prefix{"Cameras": {netip.MustParsePrefix("203.0.113.0/24")}, "Printers": {netip.MustParsePrefix("203.0.113.64/28")}}
	r := newClientsRigOf(t, loadedAliases(aliases), loadedSchedules(map[string][]platform.ScheduleRange{"Work": {{Hour: "9:00-17:00"}}}),
		map[string]any{"ztaMode": "off", "ztaInterfaces": "lan"})
	text := func(all []netip.Prefix) string {
		out := make([]string, len(all))
		for i, p := range all {
			out[i] = p.String()
		}
		return strings.Join(out, " ")
	}
	is := func(when, enforce, monitor string, exempt ...string) {
		t.Helper()
		var last string
		defer func() {
			if t.Failed() {
				t.Logf("%s: the firewall got %s", when, last)
			}
		}()
		waitFor(t, func() bool {
			c := r.replaced.Load()
			if c == nil {
				return false
			}
			var pairs []string
			for _, e := range c.Exempt {
				pairs = append(pairs, text(e.From)+" to "+text(e.To))
			}
			last = "Enforce " + text(c.Enforce) + "; Monitor " + text(c.Monitor) + "; exempt " + strings.Join(pairs, ", ")
			return text(c.Enforce) == enforce && text(c.Monitor) == monitor && slices.Equal(pairs, exempt) && (enforce+monitor == "") == (len(c.Interfaces) == 0)
		})
	}
	is("nothing sets a mode", "", "")
	policies := func(all ...string) string {
		return `{"policy/clients":{"userGroups":[{"id":"g.net","name":"Net","networks":[{"network":"198.51.100.0/24"}]},{"id":"g.some","name":"Some","networks":[{"network":"198.51.100.0/28"}]},
			{"id":"g.one","name":"One","networks":[{"network":"198.51.100.5"}]}],"policies":[` + strings.Join(all, ",") + `]}}`
	}
	policy := func(id, group, more string) string {
		return `{"id":"p.` + id + `","name":"` + id + `","enabled":true,"userGroups":[{"group":"g.` + group + `"}],` + more + `}`
	}
	serve := func(layers []decider.Layer, all ...string) {
		t.Helper()
		if err := r.save(policies(all...)); err != nil {
			t.Fatal(err)
		}
		r.layers = layers
		r.update()
	}
	one, some, net := policy("one", "one", `"ztaMode":"monitor"`), policy("some", "some", `"ztaMode":"enforce","schedule":"Work"`), policy("net", "net", `"ztaExempt":"Cameras"`)
	is2 := func(when string) {
		t.Helper()
		is(when, "198.51.100.0/30 198.51.100.4/32 198.51.100.6/31 198.51.100.8/29", "198.51.100.5/32", "198.51.100.0/24 to 203.0.113.0/24")
	}
	serve(nil, one, some, net)
	is2("the first policy that sets one decides")
	at(17*time.Hour - 200*time.Millisecond)
	r.h.tell(func(w *wants) { w.exempt = true }) // the worker sees the new time, and then the end of the Schedule by itself
	is("outside the Schedule", "", "198.51.100.5/32", "198.51.100.0/24 to 203.0.113.0/24")
	at(12 * time.Hour)
	r.h.tell(func(w *wants) { w.exempt = true })
	is2("and within it")

	all := []decider.Layer{{ID: "p.all", Bypass: true}}
	bypass := policy("all", "some", `"bypassAll":true`)
	serve(all, one, bypass, some, net)
	is("Bypass all before Enforce, and before the exemption", "", "198.51.100.5/32",
		"198.51.100.16/28 198.51.100.32/27 198.51.100.64/26 198.51.100.128/25 to 203.0.113.0/24")
	serve(all, some, bypass)
	is("Bypass all after it", "198.51.100.0/28", "")
	serve(nil, policy("one", "one", `"ztaMode":"tag"`))
	waitFor(t, func() bool { // Tag only alone turns it on too
		c := r.replaced.Load()
		return len(c.Interfaces) > 0 && len(c.Enforce)+len(c.Monitor) == 0 && len(c.ExemptFrom) == 33 && !slices.Contains(c.ExemptFrom, netip.MustParsePrefix("198.51.100.5/32"))
	})

	shares := func(when string, want ...string) {
		t.Helper()
		defer func() {
			if t.Failed() {
				t.Logf("%s: the firewall got %+v", when, r.replaced.Load())
			}
		}()
		waitFor(t, func() bool {
			var got []string
			if slices.ContainsFunc(r.replaced.Load().Exempt, func(e link.PinholeExemption) bool { return len(e.To) == 0 }) {
				return false // the Outpost refuses it
			}
			for _, s := range r.replaced.Load().Shared {
				got = append(got, s.ID+" "+text(s.From))
			}
			return slices.Equal(got, want)
		})
	}
	netShares := policy("net", "net", `"ztaShared":true`)
	serve(all, one, bypass, netShares)
	shares("who shares, but for those that bypass all first", "5c44ce53 198.51.100.16/28 198.51.100.32/27 198.51.100.64/26 198.51.100.128/25")
	serve(nil, one, netShares, policy("some", "some", `"ztaShared":true,"schedule":"Work"`))
	shares("each policy has its own", "5c44ce53 198.51.100.0/24", "f27fadd0 198.51.100.0/28")
	at(17*time.Hour - 200*time.Millisecond)
	r.h.tell(func(w *wants) { w.exempt = true })
	shares("one that is outside its Schedule has none", "5c44ce53 198.51.100.0/24")
	at(12 * time.Hour)
	serve(nil, one, policy("net", "net", `"ztaExempt":"Cameras","ztaShared":false`)) // a save keeps what it does not name
	is("one that only exempts", "", "198.51.100.5/32", "198.51.100.0/24 to 203.0.113.0/24")
	shares("does not share")
	storeOwnSettings(t, r.state, 100, map[string]any{"ztaMode": "enforce", "ztaInterfaces": "lan"})
	if _, err := r.store.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	serve(nil, net)
	is("Enforce on DNS > General, which a policy falls through to", "0.0.0.0/0 ::/0", "", "198.51.100.0/24 to 203.0.113.0/24")
	exempt := func(when, want string) {
		t.Helper()
		var last string
		defer func() {
			if t.Failed() {
				t.Logf("%s: the firewall exempts %q", when, last)
			}
		}()
		waitFor(t, func() bool {
			last = text(r.replaced.Load().ExemptFrom)
			return last == want
		})
	}
	serve(all, policy("all", "some", `"bypassAll":true,"schedule":"Work"`))
	exempt("Bypass all within its Schedule", "198.51.100.0/28")
	serve(all, bypass, policy("some", "some", `"ztaExempt":"Cameras"`), net)
	waitFor(t, func() bool { // the Outpost refuses an exemption without clients
		c := r.replaced.Load()
		return len(c.Exempt) == 1 && text(c.Exempt[0].From) == "198.51.100.16/28 198.51.100.32/27 198.51.100.64/26 198.51.100.128/25"
	})
	serve(all, policy("all", "some", `"bypassAll":true,"schedule":"Work"`))
	at(17*time.Hour - 200*time.Millisecond)
	r.h.tell(func(w *wants) { w.exempt = true })
	exempt("and once that ends, which nothing tells of", "")
	at(12 * time.Hour)
	serve(nil, policy("one", "one", `"ztaMode":"off","ztaExempt":"Printers"`))
	waitFor(t, func() bool {
		c := r.replaced.Load()
		return text(c.ExemptFrom) == "198.51.100.5/32" && len(c.Exempt) == 1 && len(c.Enforce) == 33 && !slices.ContainsFunc(c.Enforce, func(p netip.Prefix) bool { return p.Contains(lan) })
	})
	r.document(loadedAliases(nil), loadedSchedules(nil))
	r.h.platformChanged()
	waitFor(t, func() bool {
		return strings.Contains(strings.Join(r.notices.since(0), " "), `"Printers"`) && len(r.replaced.Load().Exempt) == 0
	})
	if err := r.save(`{"policy/dnsbl":{"enabled":false}}`); err != nil {
		t.Fatal(err)
	}
	exempt("no policy applies with DNSBL off", "")
	is("so the mode is that of DNS > General", "0.0.0.0/0 ::/0", "")
}

// Scenario (#5744): a lookup counts for all clients of the policies that share and apply to the address that asks, by what is known when it is answered, and for none
// once a bypass applies to it, wherever Bypass all is in the order: its blocked names are answered too.
func TestALookupIsSharedByThePoliciesOfWhoAsks(t *testing.T) {
	r := newClientsRigOf(t, loadedAliases(nil), loadedSchedules(nil), map[string]any{"ztaMode": "enforce", "ztaInterfaces": "lan"})
	if err := r.save(`{"dns":{"control":true},"policy/clients":{
		"users":[{"name":"Box","identifiers":[{"identifier":"02:00:00:00:00:07"}]}],
		"userGroups":[{"id":"g.net","name":"Net","users":[{"user":"Box"}],"networks":[{"network":"198.51.100.0/24"},{"network":"fe80::9"},{"network":"fe80::b"}]},
			{"id":"g.all","name":"All","networks":[{"network":"198.51.100.64/28"},{"network":"fe80::8"}]}],
		"policies":[{"id":"p.net","name":"net","enabled":true,"userGroups":[{"group":"g.net"}],"ztaShared":true},
			{"id":"p.all","name":"all","enabled":true,"userGroups":[{"group":"g.all"}],"bypassAll":true}]}}`); err != nil {
		t.Fatal(err)
	}
	r.layers = []decider.Layer{{ID: "p.all", Bypass: true}}
	held, release := make(chan struct{}), make(chan struct{})
	hold := sync.OnceFunc(func() { close(held); <-release })
	for mac, addresses := range map[string][]string{"02:00:00:00:00:08": {"fe80::8", "198.51.100.30"}, "02:00:00:00:00:0a": {"fe80::a", "198.51.100.40", "192.0.2.40"},
		"02:00:00:00:00:0b": {"fe80::b", "198.51.100.41", "198.51.100.66"}} {
		for _, a := range addresses {
			r.macs[netip.MustParseAddr(a)] = mac
		}
	}
	r.update()
	waitFor(t, func() bool { c := r.replaced.Load(); return c != nil && len(c.Shared) == 1 })
	r.settled()
	n := 0
	asks := func(when, client string, want bool) {
		t.Helper()
		n++
		found := netip.AddrFrom4([4]byte{203, 0, 113, byte(n)})
		m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("a.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: found.As4()}}}
		wire, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		r.h.pinholes.Reply(netip.MustParseAddr(client), wire)
		shared := func() bool { _, ok := r.opened.Load(found.String() + " 5c44ce53"); return ok }
		if want {
			waitFor(t, shared)
			return
		}
		waitFor(t, func() bool { _, ok := r.opened.Load(found.String()); return ok })
		if shared() {
			t.Errorf("%s: what %s looks up is shared; want it for the client alone", when, client)
		}
	}
	asks("a client of the policy", "198.51.100.5", true)
	asks("a link-local address in the group", "fe80::9", true)
	asks("a link-local address of a device in the group", "fe80::a", true)
	asks("a client of no policy", "192.0.2.5", false)
	asks("another address of a device in the group", "192.0.2.40", false)
	asks("a client of the policy with Bypass all on its other address", "198.51.100.41", true)
	asks("a link-local address in the group with Bypass all on its device's other", "fe80::b", false)
	asks("Bypass all after the policy that shares", "198.51.100.65", false)
	asks("Bypass all on the link-local address that asks", "fe80::8", false)

	r.read.Store(&hold) // the worker is busy from here on
	r.h.platformChanged()
	<-held
	defer close(release)
	r.macs[netip.MustParseAddr("192.0.2.7")] = "02:00:00:00:00:07"
	asks("a new address of a device in the group", "192.0.2.7", true)
	if applied, live, text, err := r.h.gateway.Control("addbypass", "198.51.100.5", "600"); !applied || !live || err != nil {
		t.Fatalf("addbypass: %v %v %q %v", applied, live, text, err)
	}
	asks("a temporary bypass that has just begun", "198.51.100.5", false)

	served := filepath.Join(r.state, snapshotFile) // the reload that an Update brings waits to open it, and no reply waits for that
	if err := errors.Join(os.Remove(served), syscall.Mkfifo(served, 0o600)); err != nil {
		t.Fatal(err)
	}
	reloaded := make(chan struct{})
	go func() { r.h.gateway.Reload(nil); close(reloaded) }()
	defer func() {
		if writer, err := os.OpenFile(served, os.O_WRONLY, 0); err != nil {
			t.Error(err)
		} else {
			_ = writer.Close()
			<-reloaded
		}
	}()
	time.Sleep(100 * time.Millisecond)
	asks("a reload that runs", "198.51.100.6", true)
	select {
	case <-reloaded:
		t.Error("the reload waited for nothing")
	default:
	}
}

// replaces is a clientsPlatform that tells every replace.
type replaces struct {
	clientsPlatform
	asked chan link.PinholeChange
}

func (p replaces) Pinholes(_ context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	if op == link.PinholesReplace {
		p.asked <- c
	}
	return nil, nil
}

// Scenario (#5744): Given a Core that has read no platform document yet, When a neighbour turns up, Then the firewall is asked
// for nothing: it keeps what the Core before set up.
func TestNothingIsTurnedOffBeforeTheFirstConfiguration(t *testing.T) {
	asked := make(chan string, 8)
	logger := log.New(io.Discard, "", 0)
	h := newPfbDNS(t.Context(), dns.Paths{}, t.TempDir(), devicePlatform{pinholePlatform{fileDNS{dir: t.TempDir(), logger: logger}, asked}},
		&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, nil, nil, nil, nil, nil, logger)
	t.Cleanup(h.stop)
	for range 2 {
		h.tell(func(w *wants) { w.exempt = true })
		waitFor(t, func() bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return !h.want.exempt
		})
	}
	select {
	case got := <-asked:
		t.Errorf("Core asked the firewall for %q", got)
	case <-time.After(100 * time.Millisecond):
	}
}

// noListeners is a Binder that cannot bind.
type noListeners struct{}

func (noListeners) Up(context.Context) (dns.Handed, error) {
	return dns.Handed{}, errors.New("no listeners")
}
func (noListeners) Down(context.Context) {}

// lostListeners is a Binder that cannot bind any more once lost is set.
type lostListeners struct {
	dns.Binder
	lost atomic.Bool
}

func (l *lostListeners) Up(ctx context.Context) (dns.Handed, error) {
	if l.lost.Load() {
		return dns.Handed{}, errors.New("the listeners are lost")
	}
	return l.Binder.Up(ctx)
}

// Scenario (#5744): Given a client that a Group Policy bypasses, When Core starts again, Then the firewall is never asked to protect the
// interface without that exemption, nor while pfB-DNS is down later; but it is asked to protect it when pfB-DNS cannot start.
func TestABypassedClientStaysExemptWhilePfbDNSDoesNotServe(t *testing.T) {
	r := newClientsRigOf(t, loadedAliases(consoles), loadedSchedules(map[string][]platform.ScheduleRange{"Work": {{Hour: "0:00-24:00"}}}),
		map[string]any{"ztaMode": "tag", "ztaInterfaces": "lan"})
	if err := r.save(strings.ReplaceAll(clientPolicies, `"deny":[{"domain":"bad.example"}]`, `"bypassAll":true`)); err != nil {
		t.Fatal(err)
	}
	r.layers = []decider.Layer{{ID: "p.lan", Bypass: true}, {ID: "p.kids", Bypass: true}}
	r.update()
	bypassed := []netip.Prefix{netip.MustParsePrefix("192.0.2.8/32"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.8/30")}
	waitFor(t, func() bool { c := r.replaced.Load(); return c != nil && slices.Equal(c.ExemptFrom, bypassed) })
	plan := r.h.own.plan.Load()
	r.h.stop()

	logger := log.New(&r.log, "", 0)
	again := func(b dns.Binder) chan link.PinholeChange {
		p := replaces{clientsPlatform{fileDNS{dir: r.state, logger: logger}, map[netip.Addr]string{otherAddr: "02:00:00:00:00:01"}, nil, nil, new(sync.Map)}, make(chan link.PinholeChange, 8)}
		r.h = newPfbDNS(t.Context(), dns.Paths{StatsDir: r.state, LogDir: r.state}, r.state, p, b, r.store, nil, nil, nil, r.location, logger)
		t.Cleanup(r.h.stop)
		return p.asked
	}
	next := func(asked chan link.PinholeChange, want []netip.Prefix) {
		t.Helper()
		select {
		case c := <-asked:
			if !slices.Equal(c.Interfaces, []string{"em1"}) || !slices.Equal(c.ExemptFrom, want) {
				t.Errorf("the firewall is asked to protect %v and to exempt %v; want em1 and %v", c.Interfaces, c.ExemptFrom, want)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the firewall is asked to protect nothing")
		}
	}
	own := &ownListeners{logf: logger.Printf, held: map[string]*os.File{}}
	own.plan.Store(plan) // Core tells it to its own binder only
	listeners := &lostListeners{Binder: own}
	asked := again(listeners)
	next(asked, bypassed)
	r.settled()
	schedules := loadedSchedules(map[string][]platform.ScheduleRange{"Work": {{Hour: "0:00-24:00"}}})
	listeners.lost.Store(true)
	storeOwnPlatform(t, r.state, freeDNSPort(t), "127.0.0.1:53") // another port: pfB-DNS starts again, and cannot
	r.document(loadedAliases(consoles), schedules)
	r.h.platformChanged()
	waitFor(t, r.h.gateway.Failed)
	r.h.tell(func(w *wants) { w.exempt = true })
	r.settled()
	select {
	case c := <-asked:
		t.Errorf("while pfB-DNS is down the firewall is asked to exempt %v", c.ExemptFrom)
	case <-time.After(200 * time.Millisecond):
	}
	// another address in the alias of a policy: the exemption follows it
	r.document(loadedAliases(map[string][]netip.Prefix{"Consoles": {netip.MustParsePrefix("203.0.113.64/30")}}), schedules)
	r.h.platformChanged()
	next(asked, []netip.Prefix{bypassed[0], bypassed[1], netip.MustParsePrefix("203.0.113.64/30")})
	r.h.stop()
	next(again(noListeners{}), nil)
}

// Scenario (#5744): Core sends its pinholes to the Outpost at its socket, on either driver.
func TestCoreSendsItsPinholesToTheOutpost(t *testing.T) {
	path := filepath.Join(scratchDir(t), "jobs.sock")
	process.SetSocket(path)
	defer process.SetSocket("")
	var got []string
	linktest.Listen(t, path, func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome {
		_ = link.AnswerPinholes(j, ctrl, files, func(op string, c link.PinholeChange) ([]link.Pinhole, error) {
			got = append(got, op+" "+strings.Join(c.Interfaces, ","))
			return nil, nil
		})
		return link.Outcome{}
	}, nil)
	for _, driver := range []dnsPlatform{fileDNS{}, outpostDNS{}} {
		if _, err := driver.Pinholes(t.Context(), link.PinholesReplace, link.PinholeChange{Interfaces: []string{"em1"}}); err != nil {
			t.Errorf("%T: %v", driver, err)
		}
	}
	if want := []string{"replace em1", "replace em1"}; !slices.Equal(got, want) {
		t.Errorf("the Outpost got %q; want %q", got, want)
	}
}

// pinholePlatform is the file platform with a firewall that tells each request.
type pinholePlatform struct {
	fileDNS
	asked chan string
}

func (p pinholePlatform) Pinholes(_ context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	if len(c.Monitor) > 0 {
		op += " monitor"
	}
	if len(c.Enforce) > 0 {
		op += " enforce"
	}
	p.asked <- op + " " + strings.Join(c.Interfaces, ",")
	return nil, nil
}

// Scenario (#5744): pfB-DNS serving with a protected interface has Core take over what the firewall holds and then set it up for the
// interface's device; pfB-DNS turned off protects nothing.
func TestTheProtectedInterfacesReachTheFirewallWhilePfbDNSServes(t *testing.T) {
	for mode, replace := range map[string]string{"tag": "replace em1", "monitor": "replace monitor em1", "enforce": "replace enforce em1"} {
		t.Run(mode, func(t *testing.T) {
			dir := scratchDir(t)
			state := filepath.Join(dir, "state")
			writeSnapshot(t, filepath.Join(state, "dnsbl.snapshot"), blockingSet("blocked.example"))
			storeOwnSettings(t, state, 1, map[string]any{"ztaMode": mode, "ztaInterfaces": "lan"})
			storeOwnPlatform(t, state, freeDNSPort(t), fakeResolver(t))
			doc := filepath.Join(state, "dns_platform.json")
			b, err := os.ReadFile(doc)
			if err != nil {
				t.Fatal(err)
			}
			store, err := settings.Open(state, settings.Production())
			if err != nil {
				t.Fatal(err)
			}
			logger := log.New(io.Discard, "", 0)
			asked := make(chan string, 8)
			h := newPfbDNS(t.Context(), dns.Paths{StatsDir: dir, LogDir: dir}, state, pinholePlatform{fileDNS{dir: state, logger: logger}, asked},
				&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, store, nil, nil, nil, nil, logger)
			t.Cleanup(h.stop)
			next := func(want string) {
				t.Helper()
				select {
				case got := <-asked:
					if got != want {
						t.Fatalf("Core asked the firewall for %q; want %q", got, want)
					}
				case <-time.After(20 * time.Second):
					t.Fatalf("Core did not ask the firewall for %q", want)
				}
			}
			next("list ")
			next(replace)
			replaceFile(t, doc, strings.Replace(string(b), `"enabled":true`, `"enabled":false`, 1), 0o600) // no Resolver: pfB-DNS serves nothing
			h.platformChanged()
			next("replace ")
		})
	}
}

// Scenario (#5744): a Core that stops still opens the pinholes of the replies that its gateway sends until it stops too, and none after that.
func TestPinholesOpenUntilTheGatewayStops(t *testing.T) {
	asked := make(chan string, 8)
	ctx, cancel := context.WithCancel(t.Context())
	logger := log.New(io.Discard, "", 0)
	h := newPfbDNS(ctx, dns.Paths{}, t.TempDir(), pinholePlatform{fileDNS{dir: t.TempDir(), logger: logger}, asked},
		&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, nil, nil, nil, nil, nil, logger)
	t.Cleanup(h.stop)
	cancel()
	<-h.done
	h.pinholes.Protect(pinhole.Protection{})
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("Core asked the firewall for nothing while its gateway still ran")
	}
	h.stop()
	h.pinholes.Protect(pinhole.Protection{Interfaces: []string{"em1"}})
	select {
	case got := <-asked:
		t.Errorf("Core asked the firewall for %q after it stopped", got)
	case <-time.After(200 * time.Millisecond):
	}
}

// devicePlatform is a pinholePlatform with two devices at two addresses each, whose requests tell what they open.
type devicePlatform struct{ pinholePlatform }

func (p devicePlatform) Neighbours(context.Context) (map[netip.Addr]link.Neighbour, error) {
	return on("em1", map[netip.Addr]string{phoneAddr: phoneMAC, otherAddr: phoneMAC,
		netip.MustParseAddr("192.0.2.9"): otherMAC, netip.MustParseAddr("192.0.2.10"): otherMAC}), nil
}

func (p devicePlatform) Pinholes(_ context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	var open []string
	for _, h := range c.Open {
		open = append(open, h.Client.String())
	}
	slices.Sort(open)
	p.asked <- strings.TrimSpace(op + " " + strings.Join(open, " "))
	if op == link.PinholesList {
		return []link.Pinhole{{Client: phoneAddr, Destination: netip.MustParseAddr("198.51.100.1")},
			{Client: netip.MustParseAddr("192.0.2.10"), Destination: netip.MustParseAddr("198.51.100.1")}}, nil
	}
	return nil, nil
}

// Scenario (#5744): when Monitor logs a denied connection of an address, that address gets what its device has open; what another rule
// logged says nothing of pfB-ZTA.
func TestADeniedConnectionHasItsAddressJoinItsDevice(t *testing.T) {
	asked := make(chan string, 8)
	logger := log.New(io.Discard, "", 0)
	h := newPfbDNS(t.Context(), dns.Paths{}, t.TempDir(), devicePlatform{pinholePlatform{fileDNS{dir: t.TempDir(), logger: logger}, asked}},
		&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, nil, nil, nil, nil, nil, logger)
	t.Cleanup(h.stop)
	h.pinholes.Protect(pinhole.Protection{Interfaces: []string{"em1"}, Monitor: link.Everyone()})
	next := func(want string) {
		t.Helper()
		select {
		case got := <-asked:
			if got != want {
				t.Fatalf("Core asked the firewall for %q; want %q", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("Core did not ask the firewall for %q", want)
		}
	}
	next("list")
	next("replace 192.0.2.10 " + phoneAddr.String())
	waitFor(t, func() bool { // the Keeper knows what the replace opened, so no patch has it again
		state, _, _ := h.pinholes.State()
		return state == pinhole.StateOn
	})
	event := blocked("198.51.100.1")
	event.Source = otherAddr
	h.denied([]firewall.Event{event})
	event.Source = netip.MustParseAddr("192.0.2.9") // a new address of another device; its patch comes after the other's, if there was one
	event.Rule.List = link.ZTAList
	h.denied([]firewall.Event{event})
	next("patch 192.0.2.9")
	event.Source = otherAddr
	h.denied([]firewall.Event{event})
	next("patch " + otherAddr.String())
}
