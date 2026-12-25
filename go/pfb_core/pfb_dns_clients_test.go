package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// clientsPlatform is the file platform with a neighbour table.
type clientsPlatform struct {
	fileDNS
	macs map[netip.Addr]string
	read *atomic.Pointer[func()] // when set, runs in Core's worker once it has read the document
	// the last replace of the pinholes
	replaced *atomic.Pointer[link.PinholeChange]
	// for whom each destination was opened: "" for a device, or the ID of those who share
	opened *sync.Map
}

func (p clientsPlatform) Pinholes(_ context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	for _, h := range c.Open { // told whole once the client's own is
		if h.Shared != "" {
			p.opened.Store(h.Destination.String()+" "+h.Shared, true)
		}
	}
	for _, h := range c.Open {
		if h.Shared == "" {
			p.opened.Store(h.Destination.String(), true)
		}
	}
	if op == link.PinholesReplace {
		p.replaced.Store(&c)
	}
	return nil, nil
}

func (p clientsPlatform) Platform(ctx context.Context) (json.RawMessage, error) {
	raw, err := p.fileDNS.Platform(ctx)
	if p.read != nil {
		if f := p.read.Load(); f != nil {
			(*f)()
		}
	}
	return raw, err
}

func (p clientsPlatform) Neighbours(context.Context) (map[netip.Addr]link.Neighbour, error) {
	return on("em1", p.macs), nil
}

// noticed keeps each text the store told its notifier: the faults that stood then, a line each.
type noticed struct {
	mu   sync.Mutex
	told []string
	hold atomic.Pointer[hang]
}

// hang is a notifier that hangs, whatever its deadline: entered gets a value once a call hangs, and released is closed to end it.
type hang struct{ entered, released chan struct{} }

func (n *noticed) Notify(_ context.Context, faults []string) error {
	if hold := n.hold.Load(); hold != nil {
		select {
		case hold.entered <- struct{}{}:
		default:
		}
		<-hold.released
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.told = append(n.told, strings.Join(faults, "\n"))
	return nil
}

// since is each text told after the first n.
func (n *noticed) since(i int) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.told[i:])
}

func (n *noticed) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.told)
}

func (n *noticed) text() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.told) == 0 {
		return ""
	}
	return n.told[len(n.told)-1]
}

// clientsRig is pfB-DNS's host with one policy for the group Kids (the alias Consoles and a User known by a MAC address) in the
// Schedule Work, and one for the group LAN.
type clientsRig struct {
	t       *testing.T
	h       *pfbDNS
	store   *settings.Store
	state   string
	notices noticed
	log     syncBuffer
	zone    atomic.Pointer[time.Location]
	port    int
	layers  []decider.Layer // what the policies decide by at the next Update
	// compiling, when set, runs as each compile of the policies begins, before it reports
	compiling atomic.Pointer[func()]
	read      atomic.Pointer[func()] // clientsPlatform's
	replaced  atomic.Pointer[link.PinholeChange]
	opened    sync.Map              // clientsPlatform's
	macs      map[netip.Addr]string // the neighbour table
}

var (
	workRanges = map[string][]platform.ScheduleRange{"Work": {{Hour: "9:00-17:00"}}}
	consoles   = map[string][]netip.Prefix{"Consoles": {netip.MustParsePrefix("203.0.113.8/30")}}
	console    = netip.MustParseAddr("203.0.113.9")
	lan        = netip.MustParseAddr("198.51.100.5")
	working    = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	evening    = time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)
)

const clientPolicies = `{"policy/clients":{"users":[{"name":"Kid","identifiers":[{"identifier":"02:00:00:00:00:01"}]}],
 "userGroups":[{"id":"g.kids","name":"Kids","users":[{"user":"Kid"}],"networks":[],"aliases":[{"alias":"Consoles"}]},
  {"id":"g.lan","name":"LAN","users":[],"networks":[{"network":"198.51.100.0/24"}],"aliases":[]}],
 "policies":[{"id":"p.kids","name":"Kids at work","enabled":true,"userGroups":[{"group":"g.kids"}],"schedule":"Work","deny":[{"domain":"bad.example"}]},
  {"id":"p.lan","name":"LAN always","enabled":true,"userGroups":[{"group":"g.lan"}],"schedule":"","deny":[{"domain":"bad.example"}]}]}}`

func loadedAliases(m map[string][]netip.Prefix) platform.Aliases {
	return platform.Aliases{Section: platform.Section{State: platform.Loaded}, Aliases: m}
}

func loadedSchedules(m map[string][]platform.ScheduleRange) platform.Schedules {
	return platform.Schedules{Section: platform.Section{State: platform.Loaded}, Schedules: m}
}

func newClientsRig(t *testing.T, a platform.Aliases, s platform.Schedules) *clientsRig {
	t.Helper()
	return newClientsRigOf(t, a, s, nil)
}

// newClientsRigOf is newClientsRig with pfB-DNS's own settings own.
func newClientsRigOf(t *testing.T, a platform.Aliases, s platform.Schedules, own map[string]any) *clientsRig {
	t.Helper()
	r := &clientsRig{t: t, state: scratchDir(t), macs: map[netip.Addr]string{otherAddr: "02:00:00:00:00:01"}}
	storeOwnSettings(t, r.state, 1, own)
	r.port = freeDNSPort(t)
	storeOwnPlatform(t, r.state, r.port, "127.0.0.1:53")
	r.document(a, s)
	var err error
	r.store, err = settings.LoadOn(settings.Platform{Settings: settings.NewFileBackend(r.state), Notifier: &r.notices}, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	logger := log.New(&r.log, "", 0)
	p := clientsPlatform{fileDNS{dir: r.state, logger: logger}, r.macs, &r.read, &r.replaced, &r.opened}
	r.zone.Store(time.UTC)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("pfB-DNS's log:\n%s", r.log.String())
			t.Logf("the notifier was told %q", r.notices.since(0))
			if held := r.h.held.Load(); held != nil {
				t.Logf("the platform read last has the aliases %v and the Schedules %v", held.aliases.Aliases, held.schedules.Schedules)
			}
		}
	})
	r.h = newPfbDNS(t.Context(), dns.Paths{StatsDir: r.state, LogDir: r.state}, r.state, p,
		&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, r.store, nil, nil, nil, r.location, logger)
	t.Cleanup(r.h.stop)
	if a.Good() && s.Good() {
		waitFor(t, func() bool { return r.h.clients.Load() != nil })
	}
	return r
}

// location is the platform's time zone, which Core reads as it begins a compile.
func (r *clientsRig) location() *time.Location {
	if f := r.compiling.Load(); f != nil {
		(*f)()
	}
	return r.zone.Load()
}

// settled returns once Core's worker has done what it was asked before, so that no read of the platform is still to come: it takes the second
// request only after the pass that took the first.
func (r *clientsRig) settled() {
	r.t.Helper()
	for range 2 {
		r.h.tell(func(w *wants) { w.unlocks = true }) // reads no platform and compiles nothing
		waitFor(r.t, func() bool {
			r.h.mu.Lock()
			defer r.h.mu.Unlock()
			return !r.h.want.unlocks
		})
	}
}

// changed tells Core that the platform changed, and returns once it has judged the policies by it.
func (r *clientsRig) changed() {
	r.t.Helper()
	r.h.platformChanged()
	r.settled()
}

// document puts a and s in the platform document.
func (r *clientsRig) document(a platform.Aliases, s platform.Schedules) {
	r.t.Helper()
	file := filepath.Join(r.state, "dns_platform.json")
	raw, err := os.ReadFile(file)
	if err != nil {
		r.t.Fatal(err)
	}
	var d platform.Document
	if err := json.Unmarshal(raw, &d); err != nil {
		r.t.Fatal(err)
	}
	d.Aliases, d.Schedules = a, s
	if raw, err = json.Marshal(d); err != nil {
		r.t.Fatal(err)
	}
	replaceFile(r.t, file, string(raw), 0o600)
}

func (r *clientsRig) save(change string) error {
	r.t.Helper()
	var changes map[string]map[string]json.RawMessage
	if err := json.Unmarshal([]byte(change), &changes); err != nil {
		r.t.Fatal(err)
	}
	_, err := r.store.Save(r.t.Context(), changes)
	r.settled() // a save has Core read the platform too
	return err
}

// update does what an Update leaves of the settings saved until now: the snapshot file, and Core told of it.
func (r *clientsRig) update() {
	r.t.Helper()
	r.updateTo(r.h.projection("policy/clients"))
}

func (r *clientsRig) updateTo(values map[string]any) {
	r.t.Helper()
	config := settings.ClientPolicies(values)
	config.DNSBLGroups = settings.DNSBLGroups(r.h.projection("feeds/dnsbl"), r.h.projection("schedule"))
	clients, err := json.Marshal(config)
	if err != nil {
		r.t.Fatal(err)
	}
	dnsValues, policy := r.h.dnsSettings()
	if _, err := decider.WriteSnapshot(filepath.Join(r.state, snapshotFile), blockingSet("blocked.example"), dnsValues, policy, decider.Policies{Clients: clients, Layers: r.layers}); err != nil {
		r.t.Fatal(err)
	}
	r.h.reload()
	r.settled()
}

// stays is becomes for policies that a save must not have changed: it looks again once Core has served the settings saved.
func (r *clientsRig) stays(addr netip.Addr, now time.Time, want ...string) {
	r.t.Helper()
	for range 2 { // a compile that began before the save may still end
		before := r.h.clients.Load()
		r.h.platformChanged()
		waitFor(r.t, func() bool { return r.h.clients.Load() != before })
	}
	if got := r.h.client(r.t.Context(), r.h.clients.Load().policies, addr, now).Policies; !slices.Equal(got, append(want, clientpolicy.Baseline)) {
		r.t.Errorf("before the Update the policies are %v, want %v as they were", got, want)
	}
}

// becomes waits until the policies of addr at now are want, Baseline aside.
func (r *clientsRig) becomes(addr netip.Addr, now time.Time, want ...string) {
	r.t.Helper()
	want = append(want, clientpolicy.Baseline)
	waitFor(r.t, func() bool {
		return slices.Equal(r.h.client(r.t.Context(), r.h.clients.Load().policies, addr, now).Policies, want)
	})
}

// Scenario (#1621): whatever a save changes of the policies waits for the next Update, in both directions: a policy switched on or off, one
// deleted, and who is in a group.
func TestASavedPolicyChangeWaitsForTheUpdate(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	off := strings.ReplaceAll(clientPolicies, `"enabled":true`, `"enabled":false`)
	moved := strings.Replace(clientPolicies, "198.51.100.0/24", "192.0.2.0/24", 1)
	var was []string
	for _, c := range []struct {
		why, change string
		becomes     []string
	}{
		{"switched on", clientPolicies, []string{"p.lan"}}, {"switched off", off, nil}, {"on again", clientPolicies, []string{"p.lan"}},
		{"the group changed", moved, nil}, {"and back", clientPolicies, []string{"p.lan"}}, {"deleted", `{"policy/clients":{"policies":[]}}`, nil},
	} {
		t.Log(c.why)
		if err := r.save(c.change); err != nil {
			t.Fatal(err)
		}
		r.stays(lan, working, was...)
		r.update()
		r.becomes(lan, working, c.becomes...)
		was = c.becomes
	}
}

// Scenario (#1621): a policy applies by the alias's members, by the MAC address the platform gives for a client's address, and in its
// Schedule; and an edit on the platform takes effect as soon as Core is told, without an Update.
func TestClientsGetTheirPoliciesFromTheSettingsAndThePlatform(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	r.becomes(console, working)
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(console, working, "p.kids")
	r.becomes(console, evening)
	r.becomes(lan, evening, "p.lan")
	if got, want := r.h.client(t.Context(), r.h.clients.Load().policies, otherAddr, working), (clientpolicy.Client{User: "Kid", Groups: []string{"g.kids"},
		Policies: []string{"p.kids", clientpolicy.Baseline}}); !reflect.DeepEqual(got, want) {
		t.Errorf("the client known by its MAC address = %+v, want %+v", got, want)
	}
	r.document(loadedAliases(map[string][]netip.Prefix{"Consoles": {netip.PrefixFrom(lan, 32)}}),
		loadedSchedules(map[string][]platform.ScheduleRange{"Work": {{Hour: "19:00-21:00"}}}))
	r.h.platformChanged()
	r.becomes(lan, evening, "p.kids", "p.lan")
	r.becomes(console, evening)
	if text := r.notices.text(); text != "" {
		t.Errorf("a notice with nothing wrong: %s", text)
	}
}

// Scenario (#1621): a deleted alias or Schedule ends its policy and tells the administrator, and one that comes back ends both. A
// platform that cannot read them now changes nothing.
func TestADeletedReferenceEndsThePolicyWithANotice(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(console, working, "p.kids")

	failed := platform.Fail(os.ErrDeadlineExceeded)
	r.document(platform.Aliases{Section: failed}, platform.Schedules{Section: failed})
	r.h.platformChanged()
	waitFor(t, func() bool { return strings.Contains(r.log.String(), "cannot give aliases") })
	r.becomes(console, working, "p.kids")
	// an Update meanwhile applies, by what the platform gave last
	if err := r.save(strings.Replace(clientPolicies, "198.51.100.0/24", "192.0.2.0/24", 1)); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(lan, working)
	r.becomes(console, working, "p.kids")
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(lan, working, "p.lan")

	for _, c := range []struct {
		a    platform.Aliases
		s    platform.Schedules
		name string
	}{{loadedAliases(nil), loadedSchedules(workRanges), `"Consoles"`}, {loadedAliases(consoles), loadedSchedules(nil), `"Work"`}} {
		r.document(c.a, c.s)
		r.h.platformChanged()
		r.becomes(console, working)
		waitFor(t, func() bool {
			text := r.notices.text()
			return strings.Contains(text, `"Kids at work"`) && strings.Contains(text, c.name)
		})
		r.document(loadedAliases(consoles), loadedSchedules(workRanges))
		r.h.platformChanged()
		r.becomes(console, working, "p.kids")
		waitFor(t, func() bool { return r.notices.text() == "" })
	}

	// a policy that is off does not apply anyway: nobody is told, not even while the Update that switches it off is served after the
	// platform changed (#5197); the group LAN moves with it, so that its policy ending says the Update is served
	from := r.notices.count()
	off := strings.Replace(clientPolicies, `"enabled":true`, `"enabled":false`, 1)
	if err := r.save(strings.Replace(off, "198.51.100.0/24", "192.0.2.0/24", 1)); err != nil {
		t.Fatal(err)
	}
	r.document(loadedAliases(nil), loadedSchedules(nil))
	tell := func() { r.store.Notify(t.Context()) } // what a compile reported is told before the next one replaces it
	r.compiling.Store(&tell)
	r.update()
	r.becomes(lan, working)
	r.store.Notify(t.Context())
	if told := r.notices.since(from); len(told) != 0 {
		t.Errorf("notices of a policy that is off: %q", told)
	}
}

// Scenario (#1621): a platform whose aliases and Schedules are named by IDs gives each a label, and the notice of one that is gone says
// the label alone, as the administrator knows no ID.
func TestANoticeSaysTheLabelOfAnID(t *testing.T) {
	r := newClientsRig(t, loadedAliases(nil), loadedSchedules(nil))
	labelled := strings.NewReplacer(`{"alias":"Consoles"}`, `{"alias":"alias-7f3a","label":"Game consoles"}`,
		`"schedule":"Work"`, `"schedule":"sched-91bc","scheduleLabel":"Office hours"`).Replace(clientPolicies)
	if err := r.save(labelled); err != nil {
		t.Fatal(err)
	}
	r.update()
	waitFor(t, func() bool {
		text := r.notices.text()
		return strings.Contains(text, `"Game consoles"`) && strings.Contains(text, `"Office hours"`)
	})
	if text := r.notices.text(); strings.Contains(text, "alias-7f3a") || strings.Contains(text, "sched-91bc") {
		t.Errorf("the notice names an ID: %s", text)
	}
}

// Scenario (#1621): a platform without aliases or Schedules refuses a save that points at one.
func TestAPlatformWithoutAliasesRefusesTheSave(t *testing.T) {
	r := newClientsRig(t, platform.Aliases{}, loadedSchedules(workRanges))
	if err := r.save(clientPolicies); err == nil || !strings.Contains(err.Error(), "policy/clients.userGroups[0].aliases[0].alias") {
		t.Errorf("a group that points at an alias = %v, want it refused", err)
	}
	if err := r.save(strings.Replace(clientPolicies, `{"alias":"Consoles"}`, "", 1)); err != nil {
		t.Errorf("without the alias = %v, want it saved", err)
	}
}

// Scenario (#1621): a save that adds a reference to what the platform does not have is refused; an edit of the policy beside one whose
// Schedule was deleted since is not, and neither is a page's dry run of what the platform stores.
func TestASaveThatAddsAMissingReferenceIsRefused(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	for field, change := range map[string]string{
		"policy/clients.policies[0].schedule":           strings.Replace(clientPolicies, `"Work"`, `"Wrok"`, 1),
		"policy/clients.userGroups[0].aliases[0].alias": strings.Replace(clientPolicies, `"Consoles"`, `"Console"`, 1),
	} {
		if err := r.save(change); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("save = %v, want %s refused", err, field)
		}
		var changes map[string]map[string]json.RawMessage
		if err := json.Unmarshal([]byte(change), &changes); err != nil {
			t.Fatal(err)
		}
		if err := r.store.Validate(changes); err != nil {
			t.Errorf("the dry run = %v", err)
		}
	}
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.document(loadedAliases(consoles), loadedSchedules(nil))
	r.changed()
	if err := r.save(strings.Replace(clientPolicies, "LAN always", "LAN", 1)); err != nil {
		t.Errorf("an edit beside the missing Schedule = %v", err)
	}
}

// Scenario (#5179): a platform that says it has no alias and no Schedule at all refuses a save that adds a reference to one; a platform that
// gives neither list cannot be checked against, and refuses none.
func TestASaveThatPointsAtNothingOfAnEmptyPlatformIsRefused(t *testing.T) {
	aliasAlone := strings.Replace(clientPolicies, `"schedule":"Work"`, `"schedule":""`, 1)
	scheduleAlone := strings.Replace(clientPolicies, `{"alias":"Consoles"}`, "", 1)
	empty := newClientsRig(t, loadedAliases(map[string][]netip.Prefix{}), loadedSchedules(noSchedules))
	for field, change := range map[string]string{"policy/clients.userGroups[0].aliases[0].alias": aliasAlone, "policy/clients.policies[0].schedule": scheduleAlone} {
		if err := empty.save(change); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("save = %v, want %s refused", err, field)
		}
	}
	if err := newClientsRig(t, loadedAliases(nil), loadedSchedules(nil)).save(clientPolicies); err != nil {
		t.Errorf("a save on a platform that gives no lists = %v, want it taken", err)
	}
}

// Scenario (#1621, #4986): pfSense reloads its filter once its time zone changed, and Core then reads the Schedules in the new one,
// in crash-loop safe mode too.
func TestAFilterReloadHasTheZoneReadAgain(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(console, working, "p.kids")
	r.zone.Store(time.FixedZone("east", 8*3600))
	// Core serves its own no-op FilterReloaded before pfB-DNS wraps its methods: pfB-DNS must take it over
	noop := method{call: func(context.Context, []byte) (any, error) { return struct{}{}, nil }}
	methods := map[string]method{"SettingsChanged": {}, "SetTemporaryUnlocks": {}, "FilterReloaded": noop}
	r.h.wrap(methods)
	if _, err := methods["FilterReloaded"].call(t.Context(), []byte(`{}`)); err != nil {
		t.Errorf("FilterReloaded = %v", err)
	}
	r.becomes(console, working) // 20:00 there
}

// Scenario (#1617): a client gets the answers of its own policies, and of its Schedules now; the same question of another client does not.
func TestAClientIsAnsweredByItsPolicies(t *testing.T) {
	always := map[string][]platform.ScheduleRange{"Always": {{Hour: "0:00-24:00"}}, "Never": nil}
	r := newClientsRig(t, loadedAliases(nil), loadedSchedules(always))
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", r.port))
	}}
	asks := func(name string) string {
		ctx, cancel := context.WithTimeout(t.Context(), watchdog)
		defer cancel()
		got, err := resolver.LookupNetIP(ctx, "ip4", name+".")
		return fmt.Sprint(got, err != nil)
	}
	const blocked = "[0.0.0.0] false"
	policy := func(id, schedule string) string {
		return `{"id":"` + id + `","name":"` + id + `","enabled":true,"userGroups":[{"group":"g"}],"schedule":"` + schedule + `","deny":[{"domain":"` + id + `.example"}]}`
	}
	for _, id := range []string{"now", "later"} {
		dnsValues, policy := r.h.dnsSettings()
		r.layers = append(r.layers, decider.Layer{ID: id, DNS: dnsValues, Policy: policy, Deny: []string{id + ".example"}, Set: dnsbl.Set{BuiltinLogFlag: "1"}})
	}
	for _, c := range []struct{ member, now string }{{"127.0.0.1", blocked}, {"192.0.2.7", ""}} {
		if err := r.save(`{"policy/clients":{"userGroups":[{"id":"g","name":"G","networks":[{"network":"` + c.member + `"}]}],"policies":[` +
			policy("now", "Always") + `,` + policy("later", "Never") + `]}}`); err != nil {
			t.Fatal(err)
		}
		r.update()
		r.becomes(netip.MustParseAddr(c.member), working, "now")
		waitFor(t, func() bool { return asks("blocked.example") == blocked }) // Baseline's
		if got := asks("now.example"); (got == blocked) != (c.now == blocked) {
			t.Errorf("with %s in the group, the policy's domain is answered %s", c.member, got)
		}
		if got := asks("later.example"); got == blocked {
			t.Errorf("a policy whose Schedule is never active decides")
		}
	}
}

// Scenario (#1617): the bypass list becomes a Group Policy at an Update. Its clients never lose their bypass: the list is emptied once the
// snapshot with the policy is served, and not before.
func TestTheBypassListIsEmptiedOnceItsPolicyIsServed(t *testing.T) {
	r := newClientsRig(t, loadedAliases(nil), loadedSchedules(nil))
	if err := r.save(`{"dns":{"groupPolicy":true,"groupPolicyBypassList":[{"cidr":"127.0.0.1"}]}}`); err != nil {
		t.Fatal(err)
	}
	list := func() int { return len(r.h.projection("dns")["groupPolicyBypassList"].([]any)) }
	r.update()
	r.stays(lan, working)
	if list() != 1 {
		t.Fatal("the list is empty before its policy is served")
	}
	clients, _, err := r.store.BypassMigrated()
	if err != nil {
		t.Fatal(err)
	}
	r.layers = []decider.Layer{{ID: settings.MigratedBypass, Bypass: true}}
	r.updateTo(clients)
	waitFor(t, func() bool { return list() == 0 })
	r.becomes(netip.MustParseAddr("127.0.0.1"), working, settings.MigratedBypass)
	if got := len(r.h.projection("policy/clients")["policies"].([]any)); got != 1 {
		t.Errorf("%d policies are stored", got)
	}
}

// A query is decided by the policies of its own snapshot, also before Core was told of the snapshot and after the next one came.
func TestAQueryGetsThePoliciesOfItsOwnSnapshot(t *testing.T) {
	r := newClientsRig(t, loadedAliases(nil), loadedSchedules(nil))
	text := func(id string) []byte {
		b, err := json.Marshal(clientpolicy.Config{Groups: []clientpolicy.Group{{ID: "g", Name: "G", Networks: []string{lan.String()}}},
			Policies: []clientpolicy.Policy{{ID: id, Name: id, Enabled: true, Groups: []string{"g"}}}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, id := range []string{"old", "new", "old"} {
		if got := r.h.policiesOf(text(id), lan); !slices.Equal(got, []string{id, clientpolicy.Baseline}) {
			t.Errorf("the policies of the snapshot %s are %v", id, got)
		}
	}
	if got := r.h.policiesOf([]byte("{"), lan); !slices.Equal(got, []string{clientpolicy.Baseline}) {
		t.Errorf("policies that do not read: %v", got)
	}
}

// Scenario (#1617): Core starts while the platform cannot give its aliases, or its Schedules. pfB-DNS serves nothing until both are read, as
// with the rest of the document: no client is answered by fewer policies than it has, and no notice calls an alias or a Schedule missing.
func TestPfbDNSServesNothingUntilTheAliasesAndTheSchedulesAreRead(t *testing.T) {
	failed := platform.Section{State: platform.Failed, Reason: "busy"}
	for name, c := range map[string]struct {
		aliases   platform.Aliases
		schedules platform.Schedules
	}{
		"aliases":            {platform.Aliases{Section: failed}, loadedSchedules(workRanges)},
		"schedules":          {loadedAliases(consoles), platform.Schedules{Section: failed}},
		"aliases, schedules": {platform.Aliases{Section: failed}, platform.Schedules{Section: failed}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newClientsRig(t, c.aliases, c.schedules)
			if err := r.save(clientPolicies); err != nil {
				t.Fatal(err)
			}
			r.update()
			waitFor(t, func() bool {
				return strings.Contains(r.log.String(), "pfB-DNS serves nothing until the platform's "+name+" can be read")
			})
			if st, err := r.h.gateway.Status(); err != nil || st.Outcome.State != "stopped" || st.Generation != 0 {
				t.Fatalf("pfB-DNS serves: %+v, %v", st, err)
			}
			r.document(loadedAliases(consoles), loadedSchedules(workRanges))
			r.h.platformChanged()
			waitFor(t, func() bool {
				st, err := r.h.gateway.Status()
				return err == nil && st.Status != nil && r.h.clients.Load() != nil
			})
			r.becomes(console, working, "p.kids")
			r.store.Notify(t.Context())
			if text := r.notices.text(); text != "" {
				t.Errorf("a notice: %q", text)
			}
		})
	}
}

// takenPort is a loopback port that pfB-DNS cannot listen on.
func takenPort(t *testing.T) int {
	t.Helper()
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { busy.Close() })
	port := busy.Addr().(*net.TCPAddr).Port
	if six, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err == nil {
		t.Cleanup(func() { six.Close() })
	}
	return port
}

// Scenario (#1621): while pfB-DNS cannot start on a new port nothing serves, which says nothing of the policies: they stay, and so does the
// notice of one that does not apply.
func TestARestartLeavesThePoliciesAndTheirNotice(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(console, working, "p.kids")
	r.document(loadedAliases(nil), loadedSchedules(workRanges))
	r.h.platformChanged()
	waitFor(t, func() bool { return strings.Contains(r.notices.text(), `"Consoles"`) })
	storeOwnPlatform(t, r.state, takenPort(t), "127.0.0.1:53")
	r.document(loadedAliases(nil), loadedSchedules(workRanges))
	r.h.platformChanged()
	waitFor(t, func() bool { st, err := r.h.gateway.Status(); return err == nil && st.Outcome.State == "failed" })
	r.changed() // while nothing serves
	if got := r.h.client(t.Context(), r.h.clients.Load().policies, lan, working).Policies; !slices.Contains(got, "p.lan") {
		t.Errorf("the policies of a LAN client are %v", got)
	}
	r.store.Notify(t.Context()) // the notifier has what Core reports now
	if text := r.notices.text(); !strings.Contains(text, `"Consoles"`) {
		t.Errorf("the notice is gone: %q", text)
	}
}

// Scenario (#5197): an Update ends as the platform brings a deleted alias back and deletes the policy's Schedule. The administrator is told
// once, of the Schedule alone, also when the same change moves pfB-DNS to a port that is taken, so that nothing serves at the end.
func TestAnUpdateTellsWhatIsMissingNowOnce(t *testing.T) {
	for name, lost := range map[string]bool{"served on": false, "the listener is lost": true} {
		t.Run(name, func(t *testing.T) {
			r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
			if err := r.save(clientPolicies); err != nil {
				t.Fatal(err)
			}
			r.update()
			r.becomes(console, working, "p.kids")
			r.document(loadedAliases(nil), loadedSchedules(workRanges))
			r.changed()
			waitFor(t, func() bool { return strings.Contains(r.notices.text(), `"Consoles"`) })
			from := r.notices.count()
			tell := func() { r.store.Notify(t.Context()) } // what a compile reported is told before the next one
			r.compiling.Store(&tell)
			if lost {
				storeOwnPlatform(t, r.state, takenPort(t), "127.0.0.1:53")
			}
			r.document(loadedAliases(consoles), loadedSchedules(nil))
			if lost {
				// the worker goes no further than telling the gateway of the port until nothing serves
				held := make(chan struct{})
				hold := sync.OnceFunc(func() { r.h.mu.Lock(); close(held) })
				r.read.Store(&hold)
				r.h.reload()
				<-held
				release := sync.OnceFunc(r.h.mu.Unlock)
				t.Cleanup(release)
				waitFor(t, func() bool { st, err := r.h.gateway.Status(); return err == nil && st.Status == nil })
				release()
				waitFor(t, func() bool { st, err := r.h.gateway.Status(); return err == nil && st.Outcome.State == "failed" })
			} else {
				r.h.reload()
			}
			r.settled()
			r.store.Notify(t.Context())
			want := []string{`the Group Policy "Kids at work" does not apply: there is no Schedule "Work", which it points at`}
			if told := r.notices.since(from); !slices.Equal(told, want) {
				t.Errorf("the administrator was told %q, want %q", told, want)
			}
		})
	}
}

// Scenario (#1621): a DNSBL group that a policy uses goes behind Core's back, as when a configuration is restored: the policy ends, and
// the notice names both.
func TestAMissingDNSBLGroupEndsThePolicyWithANotice(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	policies := strings.Replace(clientPolicies, `"deny":[{"domain":"bad.example"}]}]`, `"dnsblGroups":[{"group":"Ads"}]}]`, 1)
	if err := r.save(strings.Replace(policies, "{", `{"feeds/dnsbl":{"groups":[{"name":"Ads","action":"unbound"}]},`, 1)); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(lan, working, "p.lan")
	unchecked := settings.Production()
	unchecked.Check = nil
	behind, err := settings.Open(r.state, unchecked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := behind.Save(t.Context(), map[string]map[string]json.RawMessage{"feeds/dnsbl": {"groups": json.RawMessage("[]")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(lan, working)
	r.becomes(console, working, "p.kids")
	waitFor(t, func() bool {
		text := r.notices.text()
		return strings.Contains(text, `"LAN always"`) && strings.Contains(text, `"Ads"`)
	})
}

// Scenario (#1621, #5197): an Update whose snapshot cannot be loaded leaves the policies served before it, and they are judged by the
// platform read in the same change: a reference deleted meanwhile ends its policy with a notice.
func TestAFailedReloadJudgesTheServedPoliciesByTheNewPlatform(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(console, working, "p.kids")
	r.document(loadedAliases(nil), loadedSchedules(workRanges))
	replaceFile(t, filepath.Join(r.state, snapshotFile), "not a snapshot", 0o600)
	r.h.reload()
	r.settled()
	r.becomes(console, working)
	waitFor(t, func() bool {
		return strings.Contains(r.notices.text(), `"Kids at work"`) && strings.Contains(r.notices.text(), `"Consoles"`)
	})
	if st, err := r.h.gateway.Status(); err != nil || st.DNSBL == nil || st.DNSBL.SnapshotServed {
		t.Errorf("the status after a snapshot that cannot be loaded = %+v, %v; want the generation before it served, the load failed", st.DNSBL, err)
	}
	r.becomes(lan, working, "p.lan")
}

// Scenario (#1621): a platform whose notifier hangs holds up no change of the platform, and is told the latest once it answers.
func TestANotifierThatHangsHoldsNoPlatformChangeUp(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(console, working, "p.kids")
	h := &hang{entered: make(chan struct{}, 1), released: make(chan struct{})}
	release := sync.OnceFunc(func() { close(h.released) })
	t.Cleanup(release) // before the rig's stop, which waits for the notices
	r.notices.hold.Store(h)
	// each change is served while the notifier hangs: one the notice held up would leave becomes waiting
	r.document(loadedAliases(nil), loadedSchedules(workRanges))
	r.h.platformChanged()
	r.becomes(console, working)
	select {
	case <-h.entered:
	case <-time.After(watchdog):
		t.Fatal("STUCK: the notifier was not told of the missing alias")
	}
	r.document(loadedAliases(consoles), loadedSchedules(workRanges))
	r.h.platformChanged()
	r.becomes(console, working, "p.kids")
	r.document(loadedAliases(consoles), loadedSchedules(nil))
	r.changed()
	r.becomes(console, working)
	release()
	waitFor(t, func() bool { return strings.Contains(r.notices.text(), `"Work"`) }) // the call that hung has the alias
	if text := r.notices.text(); strings.Contains(text, `"Consoles"`) {
		t.Errorf("the notice still names the alias that is back: %q", text)
	}
}
