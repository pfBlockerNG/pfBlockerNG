package clientpolicy

import (
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	phone  = "02:00:00:00:00:01"
	laptop = "02:00:00:00:00:02"
)

var noon = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) // a Friday

func house() Config {
	return Config{
		Users: []User{
			{Name: "Kid", Identifiers: []string{phone, "192.0.2.10", "2001:db8::10"}},
			{Name: "Parent", Identifiers: []string{laptop, "192.0.2.0/25"}},
			{Name: "Lab", Identifiers: []string{"192.0.2.0/24", "2001:db8::/64"}},
		},
		Groups: []Group{
			{ID: "g.kids", Name: "Kids", Users: []string{"Kid"}},
			{ID: "g.lan", Name: "LAN", Networks: []string{"192.0.2.0/24", "2001:db8::/32"}},
			{ID: "g.one", Name: "One host", Networks: []string{"198.51.100.7"}},
		},
		Policies: []Policy{
			{ID: "p.kids", Name: "Kids", Enabled: true, Groups: []string{"g.kids"}},
			{ID: "p.off", Name: "Off", Groups: []string{"g.lan"}},
			{ID: "p.lan", Name: "LAN", Enabled: true, Groups: []string{"g.lan", "g.kids"}},
		},
	}
}

func compile(t *testing.T, c Config, p Platform) (*Generation, []Problem) {
	t.Helper()
	if errs := Validate(c); len(errs) > 0 {
		t.Fatalf("the configuration is refused: %v", errs)
	}
	return Compile(c, p, time.UTC)
}

func TestAClientsUserGroupsAndPolicies(t *testing.T) {
	g, problems := compile(t, house(), Platform{})
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	for _, c := range []struct {
		why, addr, mac string
		want           Client
	}{
		{"an address before the networks around it", "192.0.2.10", "", Client{"Kid", []string{"g.kids", "g.lan"}, []string{"p.kids", "p.lan", Baseline}}},
		{"the smallest network", "192.0.2.11", "", Client{"Parent", []string{"g.lan"}, []string{"p.lan", Baseline}}},
		{"the larger network", "192.0.2.200", "", Client{"Lab", []string{"g.lan"}, []string{"p.lan", Baseline}}},
		{"a MAC address before an address", "192.0.2.10", laptop, Client{"Parent", []string{"g.lan"}, []string{"p.lan", Baseline}}},
		{"a MAC address on an address nobody has", "203.0.113.5", phone, Client{"Kid", []string{"g.kids"}, []string{"p.kids", "p.lan", Baseline}}},
		{"a MAC address nobody has", "192.0.2.10", "02:00:00:00:00:99", Client{"Kid", []string{"g.kids", "g.lan"}, []string{"p.kids", "p.lan", Baseline}}},
		{"IPv6", "2001:db8::10", "", Client{"Kid", []string{"g.kids", "g.lan"}, []string{"p.kids", "p.lan", Baseline}}},
		{"an IPv4 address in IPv6 form", "::ffff:192.0.2.10", "", Client{"Kid", []string{"g.kids", "g.lan"}, []string{"p.kids", "p.lan", Baseline}}},
		{"a zone", "2001:db8::10%em0", "", Client{"Kid", []string{"g.kids", "g.lan"}, []string{"p.kids", "p.lan", Baseline}}},
		{"a group without a User, and no policy", "198.51.100.7", "", Client{"", []string{"g.one"}, []string{Baseline}}},
		{"nobody", "203.0.113.5", "", Client{"", nil, []string{Baseline}}},
	} {
		if got := g.Resolve(netip.MustParseAddr(c.addr), c.mac, noon); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s (%s %s): got %+v, want %+v", c.why, c.addr, c.mac, got, c.want)
		}
	}
	if got := g.Resolve(netip.Addr{}, "", noon); !reflect.DeepEqual(got, Client{Policies: []string{Baseline}}) {
		t.Errorf("no address: %+v", got)
	}
}

func TestAnAliasIsFollowed(t *testing.T) {
	c := house()
	c.Groups = append(c.Groups, Group{ID: "g.alias", Name: "Alias", Aliases: []string{"Consoles"}})
	c.Policies = append(c.Policies, Policy{ID: "p.alias", Name: "Alias", Enabled: true, Groups: []string{"g.alias", "g.one"}})
	member, one := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.7")
	applies := func(p Platform, a netip.Addr) (bool, []Problem) {
		g, problems := compile(t, c, p)
		return slices.Contains(g.Resolve(a, "", noon).Policies, "p.alias"), problems
	}
	held := Platform{Aliases: map[string][]netip.Prefix{"Consoles": {netip.MustParsePrefix("203.0.113.8/30")}}}
	if ok, problems := applies(held, member); !ok || len(problems) > 0 {
		t.Errorf("a member of the alias: %v %v", ok, problems)
	}
	empty := Platform{Aliases: map[string][]netip.Prefix{"Consoles": nil}}
	if ok, problems := applies(empty, member); ok || len(problems) > 0 {
		t.Errorf("an empty alias matches no client and is no problem: %v %v", ok, problems)
	}
	if ok, _ := applies(empty, one); !ok {
		t.Error("an empty alias takes the policy from its other group")
	}
	// Without its alias the whole policy does not apply, its other group included; Aliases nil is a platform that has none.
	for why, p := range map[string]Platform{"deleted": {Aliases: map[string][]netip.Prefix{"Other": nil}}, "no aliases here": {}} {
		ok, problems := applies(p, one)
		if want := []Problem{{Policy: "p.alias", Group: "g.alias", Kind: MissingAlias, Name: "Consoles"}}; ok || !reflect.DeepEqual(problems, want) {
			t.Errorf("%s: applies %v, problems %v, want %v", why, ok, problems, want)
		}
	}
}

func TestAPolicyFollowsItsSchedule(t *testing.T) {
	c := house()
	c.Policies[0].Schedule = "Work"
	c.Policies[2].Schedule = "Lunch"
	p := Platform{Schedules: map[string][]PlatformRange{"Work": {{Position: "1,2,3,4,5", Hour: "9:00-17:00"}}, "Lunch": {{Hour: "12:00-13:00"}}}}
	g, problems := compile(t, c, p)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	kid := netip.MustParseAddr("192.0.2.10")
	policies := func(g *Generation, hour, minute int) []string {
		return g.Resolve(kid, "", time.Date(2026, 12, 18, hour, minute, 0, 0, time.UTC)).Policies
	}
	// The order includes a clock set back (12:30 to 08:00) and one set forward past several boundaries.
	for _, s := range []struct {
		h, m int
		want []string
	}{
		{8, 59, []string{Baseline}}, {9, 0, []string{"p.kids", Baseline}}, {12, 30, []string{"p.kids", "p.lan", Baseline}},
		{8, 0, []string{Baseline}}, {12, 59, []string{"p.kids", "p.lan", Baseline}}, {13, 0, []string{"p.kids", Baseline}}, {17, 0, []string{Baseline}},
	} {
		if got := policies(g, s.h, s.m); !slices.Equal(got, s.want) {
			t.Errorf("at %02d:%02d: %v, want %v", s.h, s.m, got, s.want)
		}
	}
	for why, p := range map[string]Platform{"deleted": {Schedules: map[string][]PlatformRange{"Work": p.Schedules["Work"]}}, "no Schedules here": {}} {
		g, problems := compile(t, c, p)
		want, left := []Problem{{Policy: "p.lan", Kind: MissingSchedule, Name: "Lunch"}}, []string{"p.kids", Baseline}
		if p.Schedules == nil {
			want, left = append([]Problem{{Policy: "p.kids", Kind: MissingSchedule, Name: "Work"}}, want...), []string{Baseline}
		}
		if !reflect.DeepEqual(problems, want) {
			t.Errorf("%s: problems %v, want %v", why, problems, want)
		}
		if got := policies(g, 12, 30); !slices.Equal(got, left) {
			t.Errorf("%s: %v", why, got)
		}
	}
}

// A disabled policy with a missing reference is reported too: enabling it would not make it apply.
func TestADisabledPolicyReportsItsMissingSchedule(t *testing.T) {
	c := house()
	c.Policies[1].Schedule = "Gone"
	if _, problems := compile(t, c, Platform{}); !reflect.DeepEqual(problems, []Problem{{Policy: "p.off", Kind: MissingSchedule, Name: "Gone"}}) {
		t.Error(problems)
	}
}

func TestResolveIsSafeForConcurrentQueries(t *testing.T) {
	c := house()
	c.Policies[0].Schedule = "Odd"
	g, _ := compile(t, c, Platform{Schedules: map[string][]PlatformRange{"Odd": {{Hour: "12:00-12:30"}}}})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for n := range 200 {
				now := noon.Add(time.Duration((n+i)%2) * 45 * time.Minute)
				got := slices.Contains(g.Resolve(netip.MustParseAddr("192.0.2.10"), "", now).Policies, "p.kids")
				if want := now.Equal(noon); got != want {
					t.Errorf("at %s: %v, want %v", now, got, want)
				}
			}
		})
	}
	wg.Wait()
}

func TestValidateAcceptsDrafts(t *testing.T) {
	for why, c := range map[string]Config{
		"nothing":                         {},
		"an empty group no policy uses":   {Groups: []Group{{ID: "g", Name: "Empty"}}},
		"overlapping networks":            house(),
		"every client, by both networks":  {Groups: []Group{{ID: "g", Name: "All", Networks: []string{"0.0.0.0/0", "::/0"}}}},
		"one address in a User and group": {Users: []User{{Name: "U", Identifiers: []string{"192.0.2.1"}}}, Groups: []Group{{ID: "g", Name: "G", Networks: []string{"192.0.2.1"}}}},
	} {
		if errs := Validate(c); len(errs) > 0 {
			t.Errorf("%s: %v", why, errs)
		}
	}
}

func TestValidateNamesTheFieldItRefuses(t *testing.T) {
	user := func(ids ...string) Config { return Config{Users: []User{{Name: "U", Identifiers: ids}}} }
	member := func(g Group) Config { g.ID, g.Name = "g", "G"; return Config{Groups: []Group{g}} }
	policy := func(change func(*Config)) Config { c := house(); change(&c); return c }
	for _, c := range []struct {
		why, field string
		config     Config
	}{
		{"a User without a name", "users[0].name", Config{Users: []User{{Identifiers: []string{"192.0.2.1"}}}}},
		{"two Users of one name", "users[1].name", Config{Users: []User{{Name: "Ann", Identifiers: []string{"192.0.2.1"}}, {Name: "ANN", Identifiers: []string{"192.0.2.2"}}}}},
		{"two of one name in other letters", "users[1].name", Config{Users: []User{{Name: "\u03a3", Identifiers: []string{"192.0.2.1"}}, {Name: "\u03c2", Identifiers: []string{"192.0.2.2"}}}}},
		{"a User without identifiers", "users[0].identifiers", user()},
		{"a host name", "users[0].identifiers[0].identifier", user("phone.lan")},
		{"host bits", "users[0].identifiers[0].identifier", user("192.0.2.1/24")},
		{"an address written another way", "users[0].identifiers[0].identifier", user("2001:DB8::1")},
		{"an address with a zone", "users[0].identifiers[0].identifier", user("fe80::1%em0")},
		{"an IPv4 address in IPv6 form", "users[0].identifiers[0].identifier", user("::ffff:192.0.2.1")},
		{"a MAC address written another way", "users[0].identifiers[0].identifier", user("02-00-00-00-00-01")},
		{"a MAC address of no device", "users[0].identifiers[0].identifier", user("ff:ff:ff:ff:ff:ff")},
		{"the MAC address zero", "users[0].identifiers[0].identifier", user("00:00:00:00:00:00")},
		{"an EUI-64", "users[0].identifiers[0].identifier", user("02:00:00:00:00:00:00:01")},
		{"an identifier twice", "users[0].identifiers[1].identifier", user("192.0.2.1", "192.0.2.1")},
		{"an address again as its own network", "users[0].identifiers[1].identifier", user("192.0.2.1", "192.0.2.1/32")},
		{"an identifier of another User", "users[1].identifiers[0].identifier", Config{Users: []User{{Name: "A", Identifiers: []string{phone}}, {Name: "B", Identifiers: []string{phone}}}}},
		{"two groups of one name", "userGroups[1].name", Config{Groups: []Group{{ID: "a", Name: "A"}, {ID: "b", Name: "a"}}}},
		{"an unknown User", "userGroups[0].users[0].user", member(Group{Users: []string{"Nobody"}})},
		{"a User twice", "userGroups[0].users[1].user", func() Config {
			c := member(Group{Users: []string{"U", "U"}})
			c.Users = []User{{Name: "U", Identifiers: []string{"192.0.2.1"}}}
			return c
		}()},
		{"a network with host bits", "userGroups[0].networks[0].network", member(Group{Networks: []string{"192.0.2.1/24"}})},
		{"a MAC address as a network", "userGroups[0].networks[0].network", member(Group{Networks: []string{phone}})},
		{"a network twice", "userGroups[0].networks[1].network", member(Group{Networks: []string{"192.0.2.1", "192.0.2.1/32"}})},
		{"pfBlockerNG's own alias", "userGroups[0].aliases[0].alias", member(Group{Aliases: []string{"pfB_Europe_v4"}})},
		{"an alias without a name", "userGroups[0].aliases[0].alias", member(Group{Aliases: []string{""}})},
		{"an alias twice", "userGroups[0].aliases[1].alias", member(Group{Aliases: []string{"A", "A"}})},
		{"a policy named Baseline", "policies[0].name", policy(func(c *Config) { c.Policies[0].Name = "baseline" })},
		{"a policy with Baseline's ID", "policies[0].id", policy(func(c *Config) { c.Policies[0].ID = Baseline })},
		{"a policy for nobody", "policies[0].userGroups", policy(func(c *Config) { c.Policies[0].Groups = nil })},
		{"an unknown group", "policies[0].userGroups[0].group", policy(func(c *Config) { c.Policies[0].Groups = []string{"g.none"} })},
		{"a group twice", "policies[0].userGroups[1].group", policy(func(c *Config) { c.Policies[0].Groups = []string{"g.kids", "g.kids"} })},
		{"an empty group", "policies[0].userGroups[0].group", Config{Groups: []Group{{ID: "g", Name: "G"}}, Policies: []Policy{{ID: "p", Name: "P", Groups: []string{"g"}}}}},
		{"pfBlockerNG's own alias as exempt destinations", "policies[0].ztaExempt", policy(func(c *Config) { c.Policies[0].ZTAExempt = "pfB_Europe_v4" })},
		{"a disabled policy is held to the same", "policies[1].userGroups", policy(func(c *Config) { c.Policies[1].Groups = nil })},
	} {
		errs := Validate(c.config)
		if len(errs) != 1 || errs[0].Field != c.field || errs[0].Message == "" {
			t.Errorf("%s: got %v, want one error at %s", c.why, errs, c.field)
		}
	}
}

// A policy that uses a DNSBL group that is gone or off does not apply at all, whatever else it names.
func TestAPolicyWithoutOneOfItsDNSBLGroupsDoesNotApply(t *testing.T) {
	c := house()
	c.DNSBLGroups = map[string]bool{"Ads": true}
	c.Policies[0].DNSBLGroups = []string{"Ads", "Gone"}
	c.Policies[2].DNSBLGroups = []string{"Ads"}
	g, problems := compile(t, c, Platform{})
	if want := []Problem{{Policy: "p.kids", Kind: MissingGroup, Name: "Gone"}}; !slices.Equal(problems, want) {
		t.Errorf("problems %v, want %v", problems, want)
	}
	if got := g.Resolve(netip.MustParseAddr("192.0.2.10"), "", noon).Policies; !slices.Equal(got, []string{"p.lan", Baseline}) {
		t.Errorf("the policies that apply: %v", got)
	}
}

// others are the addresses that come after each of all.
func others(all []string) []string {
	next := make([]string, len(all))
	for i, a := range all {
		next[i] = netip.MustParseAddr(a).Next().String()
	}
	return next
}

// Scenario (#5744): the networks that a policy covers are its clients', less those of a more specific User whom it does not cover, and with
// the addresses that a User's MAC address has now, while its Schedule has it apply.
func TestTheNetworksThatAPolicyCovers(t *testing.T) {
	c := Config{
		Users: []User{{Name: "Kid", Identifiers: []string{phone}}, {Name: "Guests", Identifiers: []string{"192.0.2.0/24"}}, {Name: "Guard", Identifiers: []string{"192.0.2.128/25"}},
			{Name: "Host", Identifiers: []string{"192.0.2.0"}}},
		Groups: []Group{{ID: "g.guests", Name: "Guests", Users: []string{"Guests"}}, {ID: "g.kid", Name: "Kid", Users: []string{"Kid"}},
			{ID: "g.net", Name: "Net", Networks: []string{"198.51.100.0/24", "198.51.100.64/26", "2001:db8::/64"}}},
		Policies: []Policy{{ID: "p.guests", Name: "Guests", Enabled: true, Groups: []string{"g.guests"}}, {ID: "p.kid", Name: "Kid", Enabled: true, Groups: []string{"g.kid"}, Schedule: "Work"},
			{ID: "p.net", Name: "Net", Enabled: true, Groups: []string{"g.net"}}, {ID: "p.off", Name: "Off", Groups: []string{"g.net"}}},
	}
	g, problems := compile(t, c, Platform{Schedules: map[string][]PlatformRange{"Work": {{Hour: "9:00-17:00"}}}})
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	known := map[netip.Addr]string{netip.MustParseAddr("203.0.113.5"): phone, netip.MustParseAddr("192.0.2.9"): phone, netip.MustParseAddr("2001:db8:1::5"): phone,
		netip.MustParseAddr("203.0.113.6"): laptop, netip.MustParseAddr("fe80::5"): phone}
	for _, w := range []struct {
		why      string
		policies []string
		now      time.Time
		want     string
	}{
		{"none", nil, noon, ""},
		{"one that is off", []string{"p.off"}, noon, ""},
		{"groups by network, one in another", []string{"p.net"}, noon, "198.51.100.0/24 2001:db8::/64"},
		{"less a host, half of it and another User's address", []string{"p.guests"}, noon, "192.0.2.1/32 192.0.2.10/31 192.0.2.12/30 192.0.2.16/28 192.0.2.2/31 192.0.2.32/27 192.0.2.4/30 192.0.2.64/26 192.0.2.8/32"},
		{"a MAC address, in its Schedule", []string{"p.kid"}, noon, "192.0.2.9/32 2001:db8:1::5/128 203.0.113.5/32"},
		{"and outside it", []string{"p.kid"}, noon.Add(6 * time.Hour), ""},
	} {
		got := []string{}
		for _, p := range g.Covered(oneOf(w.policies...), known, w.now) {
			got = append(got, p.String())
		}
		slices.Sort(got)
		if strings.Join(got, " ") != w.want {
			t.Errorf("%s: %q; want %q", w.why, got, w.want)
		}
	}
	all := Config{Groups: []Group{{ID: "g", Name: "All", Networks: []string{"0.0.0.0/0"}}}, Policies: []Policy{{ID: "p", Name: "All", Enabled: true, Groups: []string{"g"}}}}
	g, _ = compile(t, all, Platform{})
	if got := g.Covered(oneOf("p"), nil, noon); len(got) != 1 || got[0].String() != "0.0.0.0/0" {
		t.Errorf("every address = %v; want 0.0.0.0/0", got)
	}

	// every second address, of 4,096: the work does not grow with its square, which takes over 300 MB
	many := make([]string, 0, 1<<11)
	for i := range 1 << 11 {
		many = append(many, netip.AddrFrom4([4]byte{10, 0, byte(i >> 7), byte(i << 1)}).String())
	}
	all.Groups = []Group{{ID: "g", Name: "All", Networks: many}, {ID: "h", Name: "Others", Networks: others(many)}}
	g, _ = compile(t, all, Platform{})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if got := g.Covered(oneOf("p"), nil, noon); len(got) != len(many) {
		t.Errorf("%d networks; want %d", len(got), len(many))
	}
	runtime.ReadMemStats(&after)
	if took := after.TotalAlloc - before.TotalAlloc; took > 32<<20 {
		t.Errorf("it took %d bytes", took)
	}
}

// oneOf is whether one of policies applies.
func oneOf(policies ...string) func([]string) bool {
	return func(applying []string) bool {
		return slices.ContainsFunc(applying, func(id string) bool { return slices.Contains(policies, id) })
	}
}

// Scenario (#5744): what the policies say of Zero Trust, in their order, for those that can apply: the mode, the members that the alias of exempt
// destinations has now, and whether a Schedule decides when. An alias that is gone exempts nothing, which is a problem to tell, and leaves the policy
// as it is.
func TestWhatThePoliciesSayOfZeroTrust(t *testing.T) {
	cameras := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	group := []string{"g"}
	g, problems := compile(t, Config{Groups: []Group{{ID: "g", Name: "G", Networks: []string{"192.0.2.0/24"}}}, Policies: []Policy{
		{ID: "p.work", Name: "Work", Enabled: true, Groups: group, Schedule: "Work", ZTAMode: "enforce", ZTAExempt: "Cameras", ZTAShared: true},
		{ID: "p.off", Name: "Off", Groups: group, ZTAMode: "monitor"},
		{ID: "p.dns", Name: "DNS only", Enabled: true, Groups: group},
		{ID: "p.gone", Name: "Gone", Enabled: true, Groups: group, ZTAMode: "tag", ZTAExempt: "Gone"},
		{ID: "p.never", Name: "Never", Enabled: true, Groups: group, Schedule: "Gone", ZTAMode: "off"},
	}}, Platform{Aliases: map[string][]netip.Prefix{"Cameras": cameras}, Schedules: map[string][]PlatformRange{"Work": {{Hour: "9:00-17:00"}}}})
	if want := []ZTA{{Policy: "p.work", Mode: "enforce", ExemptTo: cameras, Shared: true, Timed: true}, {Policy: "p.dns"}, {Policy: "p.gone", Mode: "tag"}}; !reflect.DeepEqual(g.ZTA(), want) {
		t.Errorf("the policies say %+v; want %+v", g.ZTA(), want)
	}
	if want := []Problem{{Policy: "p.gone", Kind: MissingExempt, Name: "Gone"}, {Policy: "p.never", Kind: MissingSchedule, Name: "Gone"}}; !reflect.DeepEqual(problems, want) {
		t.Errorf("the problems are %+v; want %+v", problems, want)
	}
	if got := g.Resolve(netip.MustParseAddr("192.0.2.1"), "", noon).Policies; !slices.Equal(got, []string{"p.work", "p.dns", "p.gone", Baseline}) {
		t.Errorf("the client has the policies %v", got)
	}
}
