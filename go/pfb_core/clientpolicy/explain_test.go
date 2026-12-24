package clientpolicy

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

// Scenario (#4299): a trace says of each policy that does not apply to the client why, in the policies' order, and agrees with Resolve on
// those that do.
func TestExplainSaysWhyAPolicyDoesNotApply(t *testing.T) {
	c := house()
	c.Groups = append(c.Groups, Group{ID: "g.gone", Name: "Gone", Networks: []string{"192.0.2.0/24"}, Aliases: []string{"Gone"}})
	c.Policies = []Policy{
		{ID: "p.off", Name: "Off", Groups: []string{"g.lan"}},
		{ID: "p.kids", Name: "Kids", Enabled: true, Groups: []string{"g.kids"}},
		{ID: "p.other", Name: "Other", Enabled: true, Groups: []string{"g.one"}},
		{ID: "p.night", Name: "Night", Enabled: true, Groups: []string{"g.lan"}, Schedule: "Night"},
		{ID: "p.day", Name: "Day", Enabled: true, Groups: []string{"g.lan"}, Schedule: "Day"},
		{ID: "p.alias", Name: "Alias", Enabled: true, Groups: []string{"g.gone"}},
		{ID: "p.schedule", Name: "Schedule", Enabled: true, Groups: []string{"g.lan"}, Schedule: "Gone"},
		{ID: "p.feeds", Name: "Feeds", Enabled: true, Groups: []string{"g.lan"}, DNSBLGroups: []string{"Ads"}},
	}
	g, _ := compile(t, c, Platform{Schedules: map[string][]PlatformRange{"Night": {{Hour: "20:00-24:00"}}, "Day": {{Hour: "8:00-20:00"}}}})
	addr := netip.MustParseAddr("192.0.2.10")
	missing := func(id, group string, kind ProblemKind, name string) Skipped {
		return Skipped{id, NotThere, []Problem{{id, group, kind, name}}}
	}
	always := []Skipped{{"p.off", Disabled, nil}, {"p.other", NotInGroup, nil}, missing("p.alias", "g.gone", MissingAlias, "Gone"),
		missing("p.schedule", "", MissingSchedule, "Gone"), missing("p.feeds", "", MissingGroup, "Ads")}
	insert := func(s Skipped) []Skipped { return append(append(append([]Skipped{}, always[:2]...), s), always[2:]...) }
	for _, w := range []struct {
		at   time.Time
		want []Skipped
	}{
		{noon.Add(8*time.Hour - time.Second), insert(Skipped{"p.night", OutsideSchedule, nil})},
		{noon.Add(8 * time.Hour), insert(Skipped{"p.day", OutsideSchedule, nil})},
	} {
		got := g.Explain(addr, "", w.at)
		if !reflect.DeepEqual(got.Skipped, w.want) {
			t.Errorf("at %s: skipped %+v, want %+v", w.at, got.Skipped, w.want)
		}
		if live := g.Resolve(addr, "", w.at); !reflect.DeepEqual(got.Client, live) {
			t.Errorf("at %s: Explain has %+v, Resolve %+v", w.at, got.Client, live)
		}
	}
}

// Scenario (#4299): a User is known by a MAC address and the client's is not: who the client is cannot be told.
func TestExplainSaysThatTheMACAddressIsNotKnown(t *testing.T) {
	withMACs, _ := compile(t, house(), Platform{})
	c := house()
	c.Users[0].Identifiers, c.Users[1].Identifiers = []string{"192.0.2.10"}, []string{"192.0.2.0/25"}
	without, _ := compile(t, c, Platform{})
	for _, w := range []struct {
		g    *Generation
		mac  string
		want bool
	}{{withMACs, "", true}, {withMACs, phone, false}, {without, "", false}} {
		if got := w.g.Explain(netip.MustParseAddr("192.0.2.10"), w.mac, noon).MACUnknown; got != w.want {
			t.Errorf("MAC address %q: unknown %t, want %t", w.mac, got, w.want)
		}
	}
}
