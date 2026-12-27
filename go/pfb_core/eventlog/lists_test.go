package eventlog

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// writeLists writes each list under dir, its entries one per line.
func writeLists(t *testing.T, dir string, lists map[string][]string) {
	t.Helper()
	for name, entries := range lists {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(strings.Join(entries, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnAddressIsNamedByTheListThatHoldsIt(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, map[string][]string{
		"deny/A_v4.txt":          {"10.0.0.0/7", "203.0.113.0/24", "203.0.112.0/20", "255.255.255.255", "192.0.2.1"},
		"deny/B_v4.txt":          {"192.0.2.1", "203.0.113.0/25", "255.255.255.255", "no address", "1.2.3.4/1", "9.9.9.9/024"},
		"deny/A_v6.txt":          {"2001:db8::/32", "2001:db8::1", "2000::/3", "::/1"},
		"deny/B_v6.txt":          {"2001:db8::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		"deny/notes":             {"192.0.2.200"},
		"native/A_v4.txt":        {"192.0.2.9", "100.64.0.0/10"},
		"permit/A_v4.txt":        {"192.0.2.10"},
		"match/A_v4.txt":         {"192.0.2.11"},
		"cc/GB_v4.txt":           {"198.51.100.0/24", "198.51.99.9/32"},
		"cc/GB_v6.txt":           {"2001:db8:9::9/128"},
		"deny/pfB_Europe_v6.txt": {"2001:db8:9::9/128"},
		"cc/Europe_v4.txt":       {"198.51.0.0/16"},
		"deny/pfB_Europe_v4.txt": {"198.51.0.0/16", "198.51.100.7", "198.51.99.9/32"},
	})
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: t.Logf}}
	x := l.index()
	for _, c := range []struct {
		what        string
		action      firewall.Action
		list, addr  string
		feed, entry string
	}{
		{"the last of the lists that hold the address", firewall.Block, "pfB_X_v4", "192.0.2.1", "B_v4", "192.0.2.1"},
		{"the highest address", firewall.Block, "pfB_X_v4", "255.255.255.255", "B_v4", "255.255.255.255"},
		{"the first list with a network, its widest", firewall.Block, "pfB_X_v4", "203.0.113.5", "A_v4", "203.0.112.0/20"},
		{"a network wider than its first number", firewall.Block, "pfB_X_v4", "11.1.1.1", "A_v4", "10.0.0.0/7"},
		{"IPv6, the address", firewall.Block, "pfB_X_v6", "2001:db8::1", "B_v6", "2001:db8::1"},
		{"IPv6, the highest address", firewall.Block, "pfB_X_v6", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "B_v6", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"IPv6, a network", firewall.Block, "pfB_X_v6", "2001:db8::2", "A_v6", "2000::/3"},
		{"IPv6, a network Core does not publish", firewall.Block, "pfB_X_v6", "1::1", unknown, unknown},
		{"a network Core does not publish", firewall.Block, "pfB_X_v4", "8.8.8.8", unknown, unknown},
		{"a length with zeros before it", firewall.Block, "pfB_X_v4", "9.9.9.200", "B_v4", "9.9.9.0/24"},
		{"a native list serves every action", firewall.Permit, "pfB_X_v4", "192.0.2.9", "A_v4", "192.0.2.9"},
		{"a permit rule reads no deny list", firewall.Permit, "pfB_X_v4", "192.0.2.1", unknown, unknown},
		{"a native network, after the action's lists", firewall.Permit, "pfB_X_v4", "100.64.1.1", "A_v4", "100.64.0.0/10"},
		{"a match list", firewall.Match, "pfB_X_v4", "192.0.2.11", "A_v4", "192.0.2.11"},
		{"a file that is no list", firewall.Block, "pfB_X_v4", "192.0.2.200", unknown, unknown},
		{"a continent names the country, not the continent", firewall.Block, "pfB_Europe_v4", "198.51.100.8", "GB_v4", "198.51.100.0/24"},
		{"a continent's own address", firewall.Block, "pfB_Europe_v4", "198.51.100.7", "pfB_Europe_v4", "198.51.100.7"},
		{"a country's network of one address", firewall.Block, "pfB_Europe_v4", "198.51.99.9", "GB_v4", "198.51.99.9/32"},
		{"IPv6, a country's network of one address", firewall.Block, "pfB_Europe_v6", "2001:db8:9::9", "GB_v6", "2001:db8:9::9/128"},
		{"another list never names the country", firewall.Block, "pfB_X_v4", "198.51.100.8", "pfB_Europe_v4", "198.51.0.0/16"},
		{"a rule on a list without a family", firewall.Block, "x", "192.0.2.1", "B_v4", "192.0.2.1"},
	} {
		if feed, entry, _ := x.attribute(c.action, c.list, "", netip.MustParseAddr(c.addr)); feed != c.feed || entry != c.entry {
			t.Errorf("%s: %s %s is (%s, %s), want (%s, %s)", c.what, c.action, c.addr, feed, entry, c.feed, c.entry)
		}
		// What was just named is listed (#4725): a row Alerts shows before any list changed has not moved
		logged := Logged{Action: c.action, List: c.list, Feed: c.feed, Entry: c.entry, Address: netip.MustParseAddr(c.addr)}
		if got := l.Check(logged); c.feed != unknown && !got.Listed {
			t.Errorf("%s: %+v is checked as %+v, want it listed", c.what, logged, got)
		}
	}
}

// Scenario (#4725): the Alerts page asks whether what a row of the logs names still holds its address, and which list does now.
func TestALoggedRowIsCheckedAgainstTheListsOfNow(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, map[string][]string{
		"deny/A_v4.txt":            {"203.0.113.0/24", "192.0.2.1"},
		"deny/B_v4.txt":            {"192.0.2.1"},
		"deny/A_v6.txt":            {"2001:db8::/32"},
		"deny/pfB_Europe_v4.txt":   {"198.51.0.0/16"},
		"native/N_v4.txt":          {"192.0.2.9", "192.0.2.1", "203.0.112.0/20"},
		"match/generated/G_v4.txt": {"192.0.2.11"},
		"ET/ET_Bot.txt":            {"192.0.2.20"},
		"cc/GB_v4.txt":             {"198.51.100.0/24"},
	})
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: t.Logf}}
	for _, c := range []struct {
		what                    string
		action                  firewall.Action
		list, feed, entry, addr string
		want                    Current
	}{
		{"the address is still there", firewall.Block, "pfB_X_v4", "A_v4", "192.0.2.1", "192.0.2.1", Current{Listed: true}},
		{"the network is still there", firewall.Block, "pfB_X_v4", "A_v4", "203.0.113.0/24", "203.0.113.5", Current{Listed: true}},
		{"IPv6", firewall.Block, "pfB_X_v6", "A_v6", "2001:db8::/32", "2001:db8::1", Current{Listed: true}},
		{"a native list", firewall.Permit, "pfB_X_v4", "N_v4", "192.0.2.9", "192.0.2.9", Current{Listed: true}},
		{"a generated match list", firewall.Match, "pfB_X_v4", "G_v4", "192.0.2.11", "192.0.2.11", Current{Listed: true}},
		{"another network", firewall.Block, "pfB_X_v4", "A_v4", "203.0.113.0/25", "203.0.113.5", Current{Feed: "A_v4", Entry: "203.0.113.0/24"}},
		{"another list", firewall.Block, "pfB_X_v4", "Gone_v4", "203.0.113.5", "203.0.113.5", Current{Feed: "A_v4", Entry: "203.0.113.0/24"}},
		{"a native list comes first", firewall.Block, "pfB_X_v4", "Gone_v4", "192.0.2.1", "192.0.2.1", Current{Feed: "N_v4", Entry: "192.0.2.1"}},
		{"a native network comes last", firewall.Permit, "pfB_X_v4", "Gone_v4", "203.0.113.5", "203.0.113.5", Current{Feed: "N_v4", Entry: "203.0.112.0/20"}},
		{"no list", firewall.Block, "pfB_X_v4", "A_v4", "192.0.2.77", "192.0.2.77", Current{}},
		{"a list of another action", firewall.Permit, "pfB_X_v6", "A_v6", "2001:db8::/32", "2001:db8::1", Current{}},
		{"never attributed", firewall.Block, "pfB_X_v4", unknown, unknown, "192.0.2.1", Current{Feed: "N_v4", Entry: "192.0.2.1"}},
		{"a country", firewall.Block, "pfB_Europe_v4", "GB_v4", "198.51.100.0/24", "198.51.100.8", Current{Listed: true}},
		{"a country, not its continent", firewall.Block, "pfB_Europe_v4", "DE_v4", "198.51.100.0/24", "198.51.100.8", Current{Feed: "GB_v4", Entry: "198.51.100.0/24"}}, // in no continent's list
		{"a continent's rule, another feed's address", firewall.Block, "pfB_Europe_v4", "Gone_v4", "192.0.2.1", "192.0.2.1", Current{Feed: "N_v4", Entry: "192.0.2.1"}},
		{"an ET category", firewall.Block, "pfB_X_v4", "ET_IQRisk:ET_Bot", "192.0.2.20", "192.0.2.20", Current{Listed: true}},
		{"another ET category", firewall.Block, "pfB_X_v4", "ET_IQRisk:ET_Gone", "192.0.2.20", "192.0.2.20", Current{Feed: "ET_Bot", Entry: "192.0.2.20"}},
	} {
		if got := l.Check(Logged{Action: c.action, List: c.list, Feed: c.feed, Entry: c.entry, Address: netip.MustParseAddr(c.addr)}); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
	}
}

// Scenario (#5133): the lists of the group whose rule matched are looked in first: for the address itself, then for a network around it.
// Only when none of them holds it, or the alias is of no known group, all lists of the action are, as ever.
func TestTheListsOfTheRulesGroupAreLookedInFirst(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, map[string][]string{
		"deny/A1_v4.txt":            {"192.0.2.1", "192.0.2.3", "198.51.100.0/25", "203.0.113.0/24"},
		"deny/A2_v4.txt":            {"192.0.2.1", "198.51.100.0/24", "203.0.112.0/20"},
		"deny/B1_v4.txt":            {"192.0.2.1", "192.0.2.2", "198.51.100.7", "198.51.0.0/16"},
		"deny/A1_v6.txt":            {"2001:db8::1", "2001:db8:1::/48"},
		"deny/B1_v6.txt":            {"2001:db8::1", "2001:db8:1::1", "2001:db8::/32"},
		"deny/ET_v4.txt":            {"192.0.2.20", "192.0.2.21"},
		"deny/pfB_Europe_v4.txt":    {"203.0.113.0/24"},
		"native/N1_v4.txt":          {"192.0.2.1", "192.0.2.2"},
		"native/N2_v4.txt":          {"192.0.2.1"},
		"match/M1_v4.txt":           {"192.0.2.1"},
		"permit/P1_v4.txt":          {"192.0.2.40"},
		"match/generated/M1_v4.txt": {"192.0.2.30"},
		"ET/ET_Bot.txt":             {"192.0.2.20"},
		"cc/GB_v4.txt":              {"203.0.113.0/24"},
		"ip_lists.groups": {`{"pfB_A_v4": ["deny/A2_v4", "deny/A1_v4"], "pfB_A_v6": ["deny/A1_v6"], "pfB_B_v4": ["deny/B1_v4"], "pfB_N_v4": ["native/N1_v4"],
			"pfB_M_v4": ["match/M1_v4"], "pfB_E_v4": ["deny/ET_v4"], "pfB_Europe_v4": ["deny/pfB_Europe_v4"], "pfB_Gone_v4": ["deny/Gone_v4", "none/A1_v4", "A1_v4"], "pfB_Empty_v4": [], "pfB_Asia_v4": ["permit/P1_v4"]}`},
	})
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: t.Logf}}
	x := l.index()
	for _, c := range []struct {
		what        string
		action      firewall.Action
		list, addr  string
		feed, entry string
	}{
		{"the address, the last of the group's lists", firewall.Block, "pfB_A_v4", "192.0.2.1", "A2_v4", "192.0.2.1"},
		{"the address, in one of the group's lists", firewall.Block, "pfB_A_v4", "192.0.2.3", "A1_v4", "192.0.2.3"},
		{"the group's network, not another's address", firewall.Block, "pfB_A_v4", "198.51.100.7", "A1_v4", "198.51.100.0/25"},
		{"the group's network, not another's wider one", firewall.Block, "pfB_A_v4", "198.51.100.200", "A2_v4", "198.51.100.0/24"},
		{"the group's network, not an earlier list's of another group", firewall.Block, "pfB_B_v4", "198.51.100.200", "B1_v4", "198.51.0.0/16"},
		{"the first of the group's lists with a network", firewall.Block, "pfB_A_v4", "203.0.113.5", "A1_v4", "203.0.113.0/24"},
		{"IPv6, the address", firewall.Block, "pfB_A_v6", "2001:db8::1", "A1_v6", "2001:db8::1"},
		{"IPv6, the group's network", firewall.Block, "pfB_A_v6", "2001:db8:1::1", "A1_v6", "2001:db8:1::/48"},
		{"a native group, with a rule of an action", firewall.Permit, "pfB_N_v4", "192.0.2.1", "N1_v4", "192.0.2.1"},
		{"a rule of another action on the group's alias", firewall.Permit, "pfB_A_v4", "192.0.2.3", "A1_v4", "192.0.2.3"},
		{"a match group", firewall.Match, "pfB_M_v4", "192.0.2.1", "M1_v4", "192.0.2.1"},
		{"a list of one name in the generated folder is not the group's", firewall.Match, "pfB_M_v4", "192.0.2.30", "M1_v4", "192.0.2.30"},
		{"none of the group's lists", firewall.Block, "pfB_A_v4", "192.0.2.2", "N1_v4", "192.0.2.2"},
		{"none of the group's lists, a network", firewall.Block, "pfB_A_v4", "198.51.7.7", "B1_v4", "198.51.0.0/16"},
		{"no list at all", firewall.Block, "pfB_A_v4", "100.64.0.1", unknown, unknown},
		{"a group whose lists are gone", firewall.Block, "pfB_Gone_v4", "192.0.2.1", "N2_v4", "192.0.2.1"},
		{"a group without a list", firewall.Block, "pfB_Empty_v4", "192.0.2.1", "N2_v4", "192.0.2.1"},
		{"a combined list", firewall.Block, "pfB_Deny_Aggregated_v4", "192.0.2.1", "N2_v4", "192.0.2.1"},
		{"a group from before its name was reserved for a continent", firewall.Block, "pfB_Asia_v4", "192.0.2.40", "P1_v4", "192.0.2.40"},
		{"none of that group's lists, but a country's", firewall.Block, "pfB_Asia_v4", "203.0.113.5", "GB_v4", "203.0.113.0/24"},
		{"a continent", firewall.Block, "pfB_Europe_v4", "203.0.113.5", "GB_v4", "203.0.113.0/24"},
		{"an ET IQRisk group's category", firewall.Block, "pfB_E_v4", "192.0.2.20", "ET_v4:ET_Bot", "192.0.2.20"},
		{"an ET IQRisk group's address without a category", firewall.Block, "pfB_E_v4", "192.0.2.21", "ET_v4", "192.0.2.21"},
	} {
		addr := netip.MustParseAddr(c.addr)
		if feed, entry, _ := x.attribute(c.action, c.list, "ET_v4", addr); feed != c.feed || entry != c.entry {
			t.Errorf("%s: %s %s is (%s, %s), want (%s, %s)", c.what, c.action, c.addr, feed, entry, c.feed, c.entry)
		}
		if c.feed == unknown {
			continue
		}
		if got := l.Check(Logged{Action: c.action, List: c.list, Feed: c.feed, Entry: c.entry, Address: addr}); got != (Current{Listed: true}) {
			t.Errorf("%s: checked as %+v, want it listed", c.what, got)
		}
		if strings.Contains(c.feed, ":") {
			continue
		}
		// a row of a feed that is gone is now the feed's that attribute names
		if got := l.Check(Logged{Action: c.action, List: c.list, Feed: "Was_v4", Entry: c.entry, Address: addr}); got.Feed != c.feed || got.Entry != c.entry {
			t.Errorf("%s: a feed that is gone is checked as %+v, want (%s, %s)", c.what, got, c.feed, c.entry)
		}
	}
}

// WHEN the file of the groups' lists is missing, as with the lists of an earlier Core, or damaged THEN all lists are looked in, and
// only the damage is logged.
func TestWithoutTheGroupsListsAllListsAreLookedIn(t *testing.T) {
	for name, text := range map[string]string{"missing": "", "damaged": `{"pfB_A_v4": ["deny/A1_v4"`} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeLists(t, dir, map[string][]string{"deny/A1_v4.txt": {"192.0.2.1"}, "deny/B1_v4.txt": {"192.0.2.1"}})
			if text != "" {
				writeLists(t, dir, map[string][]string{"ip_lists.groups": {text}})
			}
			logged := 0
			l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: func(string, ...any) { logged++ }}}
			if feed, _, _ := l.index().attribute(firewall.Block, "pfB_A_v4", "", netip.MustParseAddr("192.0.2.1")); feed != "B1_v4" {
				t.Errorf("expected B1_v4, actual %s", feed)
			}
			if want := len(text) > 0; logged > 1 || (logged == 1) != want {
				t.Errorf("expected a line logged: %t, actual %d", want, logged)
			}
		})
	}
}

// Scenario (#5132): the Alerts page names the alias that holds an address now
// GIVEN the lists of an Update and the groups it published them from
// WHEN a row of a feed that is gone is checked
// THEN the answer names the alias of the group that published the list found, whatever the settings say by now: a continent's for a
// country, that of the feed for an ET IQRisk category, the row's own before another's, and none for a list no alias was published from.
func TestTheAliasOfTheListThatHoldsAnAddressNowIsNamed(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, map[string][]string{
		"deny/A1_v4.txt":             {"192.0.2.1"},
		"deny/A_custom_v4.txt":       {"192.0.2.2"},
		"deny/pfB_Own_v4.txt":        {"192.0.2.3", "198.51.100.0/24"},
		"deny/DNSBLIP_v4.txt":        {"192.0.2.4"},
		"deny/Left_v4.txt":           {"192.0.2.5"},
		"native/N1_v4.txt":           {"192.0.2.6"},
		"native/Left_v4.txt":         {"192.0.2.9"},
		"deny/My_ET_v4.txt":          {"192.0.2.20"},
		"ET/ET_Bot.txt":              {"192.0.2.20", "192.0.2.21"},
		"permit/DE_v4.txt":           {"203.0.113.9"},
		"cc/DE_v4.txt":               {"198.51.100.0/24"},
		"cc/FR_v4.txt":               {"198.51.99.0/24"},
		"cc/US_v4.txt":               {"198.51.98.0/24"},
		"deny/pfB_Asia_v4.txt":       {"198.51.99.0/24"},
		"deny/pfB_Europe_v4.txt":     {"198.51.100.0/24", "198.51.99.0/24"},
		"permit/pfB_NAmerica_v4.txt": {"198.51.98.0/24"},
		"deny/pfB_PS_v4.txt":         {"198.51.97.0/24"},
		"deny/pfB_Oceania_v4.txt":    {"192.0.2.7", "198.51.96.0/24"},
		"cc/AU_v4.txt":               {"198.51.96.0/24"},
		"native/pfB_Top_v4.txt":      {"198.51.99.0/24"},
		"permit/A_custom_v4.txt":     {"192.0.2.2"},
		"deny/Shared_v4.txt":         {"192.0.2.8"},
		"native/My_ET_Local_v4.txt":  {"192.0.2.20"},
		"permit/My_ET_Pass_v4.txt":   {"192.0.2.20"},
		"ip_lists.groups": {`{"pfB_A_v4": ["deny/A1_v4", "deny/A_custom_v4"], "pfB_Z_v4": ["deny/pfB_Own_v4"], "pfB_N_v4": ["native/N1_v4"],
			"pfB_E_v4": ["deny/My_ET_v4"], "pfB_P_v4": ["permit/DE_v4", "permit/A_custom_v4"], "pfB_DNSBLIP_v4": ["deny/DNSBLIP_v4"],
			"pfB_Asia_v4": ["deny/pfB_Asia_v4"], "pfB_Europe_v4": ["deny/pfB_Europe_v4"], "pfB_NAmerica_v4": ["permit/pfB_NAmerica_v4"],
			"pfB_PS_v4": ["deny/pfB_PS_v4"], "pfB_Top_v4": ["native/pfB_Top_v4"], "pfB_S2_v4": ["deny/Shared_v4"], "pfB_S1_v4": ["deny/Shared_v4"],
			"pfB_D_v4": ["native/My_ET_Local_v4"], "pfB_AP_v4": ["permit/My_ET_Pass_v4"]}`},
	})
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: t.Logf}}
	for _, c := range []struct{ what, list, feed, addr, want string }{
		{"a feed's group", "pfB_X_v4", "Was_v4", "192.0.2.1", "pfB_A_v4"},
		{"a Custom Source's group", "pfB_X_v4", "Was_v4", "192.0.2.2", "pfB_A_v4"},
		{"a feed named like a continent's list", "pfB_X_v4", "Was_v4", "192.0.2.3", "pfB_Z_v4"},
		{"DNSBLIP", "pfB_X_v4", "Was_v4", "192.0.2.4", "pfB_DNSBLIP_v4"},
		{"a list no alias was published from", "pfB_X_v4", "Was_v4", "192.0.2.5", ""},
		{"a native list", "pfB_X_v4", "Was_v4", "192.0.2.6", "pfB_N_v4"},
		{"a native list no alias was published from", "pfB_X_v4", "Was_v4", "192.0.2.9", ""},
		{"a continent", "pfB_X_v4", "Was_v4", "198.51.97.7", "pfB_PS_v4"},
		{"a country, also a feed's name: its continent, not the feed's group", "pfB_Asia_v4", "Was_v4", "198.51.100.7", "pfB_Europe_v4"},
		{"a country two continents' rows hold: the row's own", "pfB_Asia_v4", "Was_v4", "198.51.99.7", "pfB_Asia_v4"},
		{"a country only a list of another action holds", "pfB_Asia_v4", "Was_v4", "198.51.98.7", ""},
		{"a list whose name another class has too", "pfB_X_v4", "Was_v4", "192.0.2.2", "pfB_A_v4"},
		{"a continent's list that is no longer published", "pfB_X_v4", "Was_v4", "192.0.2.7", ""},
		{"a country only such a list holds", "pfB_Asia_v4", "Was_v4", "198.51.96.7", ""},
		{"a list two aliases have: the first by name", "pfB_X_v4", "Was_v4", "192.0.2.8", "pfB_S1_v4"},
		{"an ET IQRisk category: the row's own group", "pfB_E_v4", "My_ET:ET_Gone", "192.0.2.20", "pfB_E_v4"},
		{"an ET IQRisk category: a group with such a feed, of the action", "pfB_X_v4", "My_ET:ET_Gone", "192.0.2.20", "pfB_D_v4"},
		{"a category the ET IQRisk feed does not take", "pfB_X_v4", "My_ET:ET_Gone", "192.0.2.21", ""},
		{"no list", "pfB_X_v4", "Was_v4", "192.0.2.99", ""},
	} {
		if got := l.Check(Logged{Action: firewall.Block, List: c.list, Feed: c.feed, Address: netip.MustParseAddr(c.addr)}); got.Alias != c.want {
			t.Errorf("%s: %+v, want the alias %q", c.what, got, c.want)
		}
	}
}

// Scenario: a feed's list has the name of the one Core generates for ET IQRisk, in the same class
// GIVEN both lists, and an alias published from the feed's
// WHEN a row is checked
// THEN the alias is named for an address of the feed, and none for one that only the generated list holds.
func TestAListOfTheSameNameLendsItsAliasNoAddress(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, map[string][]string{
		"match/pfB_Match_ET_v4.txt":           {"192.0.2.30"},
		"match/generated/pfB_Match_ET_v4.txt": {"192.0.2.31"},
		"ip_lists.groups":                     {`{"pfB_M_v4": ["match/pfB_Match_ET_v4"]}`},
	})
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: t.Logf}}
	for addr, want := range map[string]string{"192.0.2.30": "pfB_M_v4", "192.0.2.31": ""} {
		got := l.Check(Logged{Action: firewall.Match, List: "pfB_X_v4", Feed: "Was_v4", Address: netip.MustParseAddr(addr)})
		if got.Feed != "pfB_Match_ET_v4" || got.Alias != want {
			t.Errorf("%s: %+v, want the alias %q of that list", addr, got, want)
		}
	}
}

// Scenario (#6119): one feed in two groups
// GIVEN the feed A1 in the groups A and B, each with a list of its own of it, a Custom Source in A, and Reputation blocking a /24 in both
// WHEN their addresses are looked up
// THEN every name is the feed's, without the group; the group decides which list counts; and Custom is set for the Custom Source alone.
func TestAFeedInTwoGroupsIsNamedWithoutTheGroup(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, map[string][]string{
		"deny/A.A1_v4.txt":    {"192.0.2.1", "198.51.100.0/24"},
		"deny/A.Mine_v4.txt":  {"198.51.100.7"},
		"deny/B.A1_v4.txt":    {"192.0.2.2", "198.51.100.0/25", "203.0.113.0/24"},
		"deny/B.Names_v4.txt": {"203.0.113.7"},
		"ip_lists.groups":     {`{"pfB_A_v4": ["deny/A.A1_v4", "deny/A.Mine_v4 typed"], "pfB_B_v4": ["deny/B.A1_v4", "deny/B.Names_v4 resolved"]}`},
		"ip_lists.reputation": {`{"pfB_A_v4": {"networks": ["198.51.100.0/24", "203.0.113.0/24"], "entries": {"A.A1_v4": ["198.51.100.7", "198.51.100.8"]}}, "pfB_B_v4": {"networks": ["203.0.113.0/24"], "entries": {"B.A1_v4": ["203.0.113.9"]}}}`},
	})
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: t.Logf}}
	for _, c := range []struct {
		list, addr string
		want       Current
	}{
		{"pfB_A_v4", "192.0.2.1", Current{Feed: "A1_v4", Entry: "192.0.2.1", Alias: "pfB_A_v4"}},
		{"pfB_X_v4", "192.0.2.2", Current{Feed: "A1_v4", Entry: "192.0.2.2", Alias: "pfB_B_v4"}},
		{"pfB_B_v4", "198.51.100.8", Current{Feed: "A1_v4", Entry: "198.51.100.0/25", Alias: "pfB_B_v4"}},
		{"pfB_A_v4", "198.51.100.7", Current{Feed: "A1_v4", Entry: "198.51.100.7", Alias: "pfB_A_v4", Reputation: "198.51.100.0/24", Custom: true}},
		{"pfB_A_v4", "198.51.100.8", Current{Feed: "A1_v4", Entry: "198.51.100.8", Alias: "pfB_A_v4", Reputation: "198.51.100.0/24"}},
		{"pfB_B_v4", "203.0.113.7", Current{Feed: "Reputation", Entry: "203.0.113.0/24", Alias: "pfB_B_v4", Reputation: "203.0.113.0/24", Custom: true}},
		{"pfB_Deny_Aggregated_v4", "203.0.113.9", Current{Feed: "A1_v4", Entry: "203.0.113.9", Alias: "pfB_B_v4", Reputation: "203.0.113.0/24"}},
	} {
		row := Logged{Action: firewall.Block, List: c.list, Feed: "Was_v4", Entry: c.addr, Address: netip.MustParseAddr(c.addr)}
		if got := l.Check(row); got != c.want {
			t.Errorf("%s on %s: %+v, want %+v", c.addr, c.list, got, c.want)
		}
		row.Feed, row.Entry = c.want.Feed, c.want.Entry
		if got := l.Check(row); !got.Listed {
			t.Errorf("%s on %s: the row of now is checked as %+v, want it listed", c.addr, c.list, got)
		}
	}
	holders, _, whole := l.Holders("deny", "pfB_B_v4", netip.MustParseAddr("192.0.2.2"))
	if len(holders) != 1 || holders[0].Feed != "A1_v4" || !whole {
		t.Errorf("the lists of B that hold 192.0.2.2 = %+v (whole: %t), want A1_v4", holders, whole)
	}
	for table, want := range map[string]Holder{"pfB_A_v4": {Feed: "Mine_v4", Entry: "198.51.100.7", Mark: Typed}, "pfB_B_v4": {Feed: "Names_v4", Entry: "203.0.113.7", Mark: Resolved}} {
		if holders, _, _ := l.Holders("deny", table, netip.MustParseAddr(want.Entry)); !slices.Contains(holders, want) {
			t.Errorf("the lists of %s that hold %s = %+v, want %+v of them", table, want.Entry, holders, want)
		}
	}
}
