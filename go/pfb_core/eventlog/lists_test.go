package eventlog

import (
	"net/netip"
	"os"
	"path/filepath"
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
		"deny/B_v4.txt":          {"192.0.2.1", "203.0.113.0/25", "255.255.255.255", "no address"},
		"deny/A_v6.txt":          {"2001:db8::/32", "2001:db8::1", "::/1"},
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
		{"IPv6, a network", firewall.Block, "pfB_X_v6", "2001:db8::2", "A_v6", "::/1"},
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
		if feed, entry := x.attribute(c.action, c.list, "", netip.MustParseAddr(c.addr)); feed != c.feed || entry != c.entry {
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
		{"a country, not its continent", firewall.Block, "pfB_Europe_v4", "DE_v4", "198.51.100.0/24", "198.51.100.8", Current{Feed: "GB_v4", Entry: "198.51.100.0/24"}},
		{"a continent's rule, another feed's address", firewall.Block, "pfB_Europe_v4", "Gone_v4", "192.0.2.1", "192.0.2.1", Current{Feed: "N_v4", Entry: "192.0.2.1"}},
		{"an ET category", firewall.Block, "pfB_X_v4", "ET_IQRisk:ET_Bot", "192.0.2.20", "192.0.2.20", Current{Listed: true}},
		{"another ET category", firewall.Block, "pfB_X_v4", "ET_IQRisk:ET_Gone", "192.0.2.20", "192.0.2.20", Current{Feed: "ET_Bot", Entry: "192.0.2.20"}},
	} {
		if got := l.Check(Logged{Action: c.action, List: c.list, Feed: c.feed, Entry: c.entry, Address: netip.MustParseAddr(c.addr)}); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
	}
}
