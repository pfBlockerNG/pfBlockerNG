package clientpolicy

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

func TestAGenerationSaysWhetherItNeedsMACs(t *testing.T) {
	c := house()
	if g, _ := compile(t, c, Platform{}); !g.NeedsMAC() {
		t.Error("a User with a MAC address needs the clients' MAC addresses")
	}
	for i := range c.Users {
		c.Users[i].Identifiers = []string{netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}).String()}
	}
	if g, _ := compile(t, c, Platform{}); g.NeedsMAC() {
		t.Error("without a MAC address among the Users none is needed")
	}
}

// A platform without aliases or Schedules is told apart from one that lacks the one named: only there is the reference refused.
func TestAPlatformWithoutAliasesOrSchedulesRefusesReferences(t *testing.T) {
	c := house()
	c.Groups[1].Aliases = []string{"Consoles", "Phones"}
	c.Policies[1].ZTAExempt, c.Policies[2].Schedule = "Phones", "Work"
	fields := func(errs []FieldError) (out []string) {
		for _, e := range errs {
			if e.Message == "" {
				t.Errorf("%s is refused without a reason", e.Field)
			}
			out = append(out, e.Field)
		}
		return out
	}
	alias, schedule := []string{"userGroups[1].aliases[0].alias", "userGroups[1].aliases[1].alias", "policies[1].ztaExempt"}, []string{"policies[2].schedule"}
	for _, p := range []struct {
		aliases, schedules bool
		want               []string
	}{{true, true, nil}, {false, true, alias}, {true, false, schedule}, {false, false, append(alias[:3:3], schedule...)}} {
		if got := fields(Unsupported(c, p.aliases, p.schedules)); !reflect.DeepEqual(got, p.want) {
			t.Errorf("aliases %v, Schedules %v: refused %v, want %v", p.aliases, p.schedules, got, p.want)
		}
	}
}

// A save that adds a reference to an alias or a Schedule the platform does not have is refused; one that was broken already is not, nor is one
// on a platform whose lists were not read.
func TestAReferenceASaveAddsIsThere(t *testing.T) {
	before, after := house(), house()
	before.Groups[1].Aliases, after.Groups[1].Aliases = []string{"Gone"}, []string{"Gone", "Consoles", "Phones"}
	before.Policies[0].Schedule, after.Policies[0].Schedule = "Old", "Old"
	after.Policies[2].Schedule = "Work"
	before.Policies[1].ZTAExempt, after.Policies[1].ZTAExempt = "Gone", "Gone"
	after.Policies[0].ZTAExempt, after.Policies[2].ZTAExempt = "Phones", "Consoles"
	got := Dangling(before, after, Platform{Aliases: map[string][]netip.Prefix{"Consoles": nil}, Schedules: map[string][]platform.ScheduleRange{}})
	if len(got) != 3 || got[0].Field != "userGroups[1].aliases[2].alias" || got[1].Field != "policies[0].ztaExempt" || got[2].Field != "policies[2].schedule" {
		t.Errorf("refused %v, want the alias Phones twice and the Schedule Work", got)
	}
	if got := Dangling(before, after, Platform{}); len(got) > 0 {
		t.Errorf("before the platform is read: refused %v", got)
	}
}
