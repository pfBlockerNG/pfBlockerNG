package eventlog

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// reputed are the lists after Reputation put 192.0.2.0/24 in that of A1, whose own entries there, and those of A2, are kept beside them.
var reputed = map[string][]string{
	"deny/A1_v4.txt":      {"192.0.2.0/24", "198.51.100.1"},
	"deny/A2_v4.txt":      {"203.0.113.0/24"},
	"deny/B1_v4.txt":      {"192.0.2.0/24"},
	"ET/ET_Bot.txt":       {"192.0.2.10", "192.0.2.77"},
	"ip_lists.groups":     {`{"pfB_A_v4": ["deny/A1_v4", "deny/A2_v4"], "pfB_B_v4": ["deny/B1_v4"]}`},
	"ip_lists.reputation": {`{"pfB_A_v4": {"networks": ["192.0.2.0/24"], "entries": {"A1_v4": ["192.0.2.33", "192.0.2.9"], "A2_v4": ["192.0.2.64/30", "192.0.2.10", "192.0.2.33"]}}, "pfB_C_v4": {"networks": ["192.0.2.0/24"], "entries": {"C1_v4": ["192.0.2.78"]}}}`},
}

func blockedBy(list, addr string) firewall.Event {
	e := block(addr, 443)
	e.Rule.List = list
	return e
}

// Scenario (#5134): a row says that Reputation blocked its address
// GIVEN a /24 that Reputation blocks in the group A
// WHEN packets of its addresses, of one outside and of one that another group's feed lists are logged
// THEN the rows of the first name the feed with its own entry, or Reputation when no feed holds the address, and end in the /24 before the
// duplicate mark; the others are the rows they always were; and syslog gets the /24 as reputation=.
func TestARowSaysThatReputationBlockedIt(t *testing.T) {
	r := start(t, func(r *rig, _ *Config) {
		r.on.Store(true)
		writeLists(t, r.dir, reputed)
	})
	r.Events([]firewall.Event{blockedBy("pfB_A_v4", "192.0.2.9"), blockedBy("pfB_A_v4", "192.0.2.9"), blockedBy("pfB_A_v4", "192.0.2.65"),
		blockedBy("pfB_A_v4", "192.0.2.77"), blockedBy("pfB_A_v4", "198.51.100.1"), blockedBy("pfB_B_v4", "192.0.2.9")})
	want := []struct {
		entry, feed string
		end         []string
		syslog      bool
	}{
		{"192.0.2.9", "A1_v4", []string{"192.0.2.0/24", "+"}, true},
		{"192.0.2.9", "A1_v4", []string{"192.0.2.0/24", "-"}, true},
		{"192.0.2.64/30", "A2_v4", []string{"192.0.2.0/24", "+"}, true},
		{"192.0.2.0/24", "Reputation", []string{"192.0.2.0/24", "+"}, true},
		{"198.51.100.1", "A1_v4", []string{"+"}, false},
		{"192.0.2.0/24", "B1_v4", []string{"+"}, false},
	}
	for i, row := range r.rows("ip_block.log", len(want)) {
		c := strings.Split(row, ",")
		if w := want[i]; c[15] != w.entry || c[16] != w.feed || !slices.Equal(c[22:], w.end) {
			t.Errorf("row %d: %s, want the entry %s of %s and the end %q", i, row, w.entry, w.feed, w.end)
		}
		if line := r.sent(); strings.Contains(line, " reputation=192.0.2.0/24") != want[i].syslog || strings.Contains(line, "reputation=") != want[i].syslog {
			t.Errorf("row %d: syslog %q, want the /24: %t", i, line, want[i].syslog)
		}
	}
	if row := r.rows("unified.log", 5)[0]; !strings.HasPrefix(row, "Block,") || !strings.HasSuffix(row, ",192.0.2.0/24,+") {
		t.Errorf("unified.log: %s, want the row of the block log", row)
	}
}

// WHEN Reputation blocked an address THEN its entry of the journal has the /24 in a field of its own, and others have none.
func TestAJournalEntrySaysThatReputationBlockedIt(t *testing.T) {
	r, journal := journaled(t, func(r *rig, _ *Config) { writeLists(t, r.dir, reputed) })
	r.SetNames(platform.Firewall{})
	for _, c := range []struct{ addr, feed, entry, reputation, about string }{
		{"192.0.2.9", "A1_v4", "192.0.2.9", "192.0.2.0/24", ": list pfB_A_v4, feed A1_v4, reputation 192.0.2.0/24"},
		{"192.0.2.77", "Reputation", "192.0.2.0/24", "192.0.2.0/24", ": list pfB_A_v4, feed Reputation, reputation 192.0.2.0/24"},
		{"198.51.100.1", "A1_v4", "198.51.100.1", "", ": list pfB_A_v4, feed A1_v4"},
	} {
		r.Events([]firewall.Event{blockedBy("pfB_A_v4", c.addr)})
		got := journal.Next()
		if got["PFB_FEED"] != c.feed || got["PFB_ENTRY"] != c.entry || got["PFB_REPUTATION"] != c.reputation || !strings.Contains(got["MESSAGE"], c.about) {
			t.Errorf("%s: %v, want %+v", c.addr, got, c)
		}
	}
}

// Scenario Outline (#5134): Alerts asks what matches now
// GIVEN a /24 that Reputation blocks now
// WHEN a row of <then> is checked
// THEN it is listed only when the same would be logged now, and the answer has the /24 whenever it is what blocks the address.
func TestALoggedRowIsCheckedAgainstReputation(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, reputed)
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: t.Logf}}
	const net = "192.0.2.0/24"
	for _, c := range []struct{ then, list, feed, entry, addr, want string }{
		{"the feed and Reputation", "pfB_A_v4", "A1_v4", "192.0.2.9", "192.0.2.9", `{"listed":true,"feed":"","entry":"","alias":"","reputation":"192.0.2.0/24","custom":false}`},
		{"Reputation", "pfB_A_v4", "Reputation", net, "192.0.2.77", `{"listed":true,"feed":"","entry":"","alias":"","reputation":"192.0.2.0/24","custom":false}`},
		{"Reputation, before a feed listed the address", "pfB_A_v4", "Reputation", net, "192.0.2.9", `{"listed":false,"feed":"A1_v4","entry":"192.0.2.9","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"a feed that dropped the address", "pfB_A_v4", "A1_v4", "192.0.2.77", "192.0.2.77", `{"listed":false,"feed":"Reputation","entry":"192.0.2.0/24","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"the /24 as if the feed listed it, before the marker", "pfB_A_v4", "A1_v4", net, "192.0.2.77", `{"listed":false,"feed":"Reputation","entry":"192.0.2.0/24","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"the first of two feeds that list the address", "pfB_A_v4", "A1_v4", "192.0.2.33", "192.0.2.33", `{"listed":true,"feed":"","entry":"","alias":"","reputation":"192.0.2.0/24","custom":false}`},
		{"the second of them, which a new row names", "pfB_A_v4", "A2_v4", "192.0.2.33", "192.0.2.33", `{"listed":true,"feed":"","entry":"","alias":"","reputation":"192.0.2.0/24","custom":false}`},
		{"a combined list, of an address that A blocks", "pfB_Deny_Aggregated_v4", "Was_v4", "192.0.2.33", "192.0.2.33", `{"listed":false,"feed":"A2_v4","entry":"192.0.2.33","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"a category, where the feed lists the address and the category still does", "pfB_A_v4", "A2:ET_Bot", "192.0.2.10", "192.0.2.10", `{"listed":true,"feed":"","entry":"","alias":"","reputation":"192.0.2.0/24","custom":false}`},
		{"a category that dropped it, for another one", "pfB_A_v4", "A2:ET_Old", "192.0.2.10", "192.0.2.10", `{"listed":false,"feed":"ET_Bot","entry":"192.0.2.10","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"a category, where only the feed lists the address now", "pfB_A_v4", "A2:ET_Old", "192.0.2.65", "192.0.2.65", `{"listed":false,"feed":"A2_v4","entry":"192.0.2.64/30","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"a category of an address that no feed lists now", "pfB_A_v4", "A2:ET_Old", "192.0.2.77", "192.0.2.77", `{"listed":false,"feed":"Reputation","entry":"192.0.2.0/24","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"a category that still lists the address, where no feed does", "pfB_A_v4", "A2:ET_Bot", "192.0.2.77", "192.0.2.77", `{"listed":false,"feed":"Reputation","entry":"192.0.2.0/24","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"a feed that moved to another group with the address", "pfB_A_v4", "C1_v4", "192.0.2.78", "192.0.2.78", `{"listed":false,"feed":"Reputation","entry":"192.0.2.0/24","alias":"pfB_A_v4","reputation":"192.0.2.0/24","custom":false}`},
		{"a provider's own /24", "pfB_B_v4", "B1_v4", net, "192.0.2.77", `{"listed":true,"feed":"","entry":"","alias":"","reputation":"","custom":false}`},
		{"Reputation, where a feed lists the /24 now", "pfB_B_v4", "Reputation", net, "192.0.2.77", `{"listed":false,"feed":"B1_v4","entry":"192.0.2.0/24","alias":"pfB_B_v4","reputation":"","custom":false}`},
		{"Reputation, of an address nothing blocks now", "pfB_A_v4", "Reputation", "100.64.0.0/24", "100.64.0.1", `{"listed":false,"feed":"","entry":"","alias":"","reputation":"","custom":false}`},
		{"a feed, outside the /24", "pfB_A_v4", "A1_v4", "198.51.100.1", "198.51.100.1", `{"listed":true,"feed":"","entry":"","alias":"","reputation":"","custom":false}`},
	} {
		got, err := json.Marshal(l.Check(Logged{Action: firewall.Block, List: c.list, Feed: c.feed, Entry: c.entry, Address: netip.MustParseAddr(c.addr)}))
		if err != nil || string(got) != c.want {
			t.Errorf("%s: %s (%v), want %s", c.then, got, err, c.want)
		}
	}
}

// WHEN two aliases are made from one list, or a list of another kind has its name THEN the rule's own alias decides, and the other list has
// no marker.
func TestReputationIsThatOfTheListThatHoldsTheAddress(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, reputed)
	writeLists(t, dir, map[string][]string{
		"native/A1_v4.txt":    {"192.0.2.50"},
		"ip_lists.groups":     {`{"pfB_A_v4": ["deny/A1_v4"], "pfB_C_v4": ["deny/A1_v4"], "pfB_N_v4": ["native/A1_v4"]}`},
		"ip_lists.reputation": {`{"pfB_A_v4": {"networks": ["192.0.2.0/24"], "entries": {}}, "pfB_C_v4": {"networks": ["192.0.2.0/24"], "entries": {"A1_v4": ["192.0.2.9"]}}}`},
	})
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: t.Logf}}
	for _, c := range []struct{ list, addr, feed, alias, reputation string }{
		{"pfB_A_v4", "192.0.2.9", "Reputation", "pfB_A_v4", "192.0.2.0/24"},
		{"pfB_C_v4", "192.0.2.9", "A1_v4", "pfB_C_v4", "192.0.2.0/24"},
		{"pfB_Deny_Aggregated_v4", "192.0.2.9", "Reputation", "pfB_A_v4", "192.0.2.0/24"},
		{"pfB_N_v4", "192.0.2.50", "A1_v4", "pfB_N_v4", ""},
	} {
		got := l.Check(Logged{Action: firewall.Block, List: c.list, Feed: "Was_v4", Entry: c.addr, Address: netip.MustParseAddr(c.addr)})
		if got.Feed != c.feed || got.Alias != c.alias || got.Reputation != c.reputation {
			t.Errorf("%s on %s: %+v, want %+v", c.addr, c.list, got, c)
		}
	}
}

// Scenario (#6049): Reputation never acts on the list of a continent
// GIVEN a /24 that Reputation blocks in the group C, whose Custom Source has addresses there, and a continent that has them too
// WHEN a packet of one is logged, and the row is checked
// THEN the row of the continent has no /24. That of a combined list has it, and so has that of an older group with a continent's name.
func TestARowOfAContinentHasNoReputationOfAnotherAlias(t *testing.T) {
	r := start(t, func(r *rig, _ *Config) {
		writeLists(t, r.dir, map[string][]string{
			"deny/C1_v4.txt":         {"198.51.100.0/24"},
			"deny/C_custom_v4.txt":   {"198.51.100.7", "198.51.100.8"},
			"deny/pfB_Europe_v4.txt": {"198.51.0.0/16"},
			"deny/Old_v4.txt":        {"203.0.113.0/24"},
			"ip_lists.groups":        {`{"pfB_C_v4": ["deny/C1_v4", "deny/C_custom_v4"], "pfB_Europe_v4": ["deny/pfB_Europe_v4"], "pfB_Asia_v4": ["deny/Old_v4"]}`},
			"ip_lists.reputation":    {`{"pfB_C_v4": {"networks": ["198.51.100.0/24"], "entries": {}}, "pfB_Asia_v4": {"networks": ["203.0.113.0/24"], "entries": {}}}`},
		})
	})
	for i, c := range []struct{ list, addr, entry, feed, reputation string }{
		{"pfB_Europe_v4", "198.51.100.7", "198.51.100.7", "C_custom_v4", ""},
		{"pfB_Deny_Aggregated_v4", "198.51.100.8", "198.51.100.0/24", "Reputation", "198.51.100.0/24"},
		{"pfB_Asia_v4", "203.0.113.9", "203.0.113.0/24", "Reputation", "203.0.113.0/24"},
	} {
		r.Events([]firewall.Event{blockedBy(c.list, c.addr)})
		end := []string{"+"}
		if c.reputation != "" {
			end = []string{c.reputation, "+"}
		}
		if row := strings.Split(r.rows("ip_block.log", i+1)[i], ","); row[15] != c.entry || row[16] != c.feed || !slices.Equal(row[22:], end) {
			t.Errorf("%s: %q, want the entry %s of %s and the end %q", c.list, row, c.entry, c.feed, end)
		}
		want := Current{Listed: true, Reputation: c.reputation, Custom: c.list == "pfB_Deny_Aggregated_v4"}
		if got := r.Check(Logged{Action: firewall.Block, List: c.list, Feed: c.feed, Entry: c.entry, Address: netip.MustParseAddr(c.addr)}); got != want {
			t.Errorf("%s: %+v, want %+v", c.list, got, want)
		}
	}
}

// WHEN the feed that holds an address of such a /24 is an ET IQRisk one THEN the row names its category, as without Reputation; an address
// no feed holds has no category.
func TestAnETCategoryIsNamedWithReputation(t *testing.T) {
	t.Run("the fixed word is no ET feed", func(t *testing.T) {
		r := start(t, func(r *rig, _ *Config) {
			r.settings.Store(&Settings{ETHeader: "Rep"})
			writeLists(t, r.dir, reputed)
		})
		r.Events([]firewall.Event{blockedBy("pfB_A_v4", "192.0.2.77")})
		if row := r.rows("ip_block.log", 1)[0]; !strings.Contains(row, ",192.0.2.0/24,Reputation,") {
			t.Errorf("%s, want Reputation", row)
		}
	})
	r := start(t, func(r *rig, _ *Config) {
		r.settings.Store(&Settings{ETHeader: "A2"})
		writeLists(t, r.dir, reputed)
	})
	r.Events([]firewall.Event{blockedBy("pfB_A_v4", "192.0.2.10"), blockedBy("pfB_A_v4", "192.0.2.77")})
	for i, row := range r.rows("ip_block.log", 2) {
		if want := []string{",192.0.2.10,A2:ET_Bot,", ",192.0.2.0/24,Reputation,"}[i]; !strings.Contains(row, want) || !strings.HasSuffix(row, ",192.0.2.0/24,+") {
			t.Errorf("%s, want %s and the /24 at its end", row, want)
		}
	}
	for addr, feed := range map[string]string{"192.0.2.10": "A2:ET_Bot", "192.0.2.77": "Reputation"} {
		entry := map[string]string{"192.0.2.10": "192.0.2.10", "192.0.2.77": "192.0.2.0/24"}[addr]
		if got := r.Check(Logged{Action: firewall.Block, List: "pfB_A_v4", Feed: feed, Entry: entry, Address: netip.MustParseAddr(addr)}); !got.Listed {
			t.Errorf("%s: %+v, want it listed", addr, got)
		}
	}
}

// WHEN the file of the entries is damaged THEN that is logged once, and the rows are as without Reputation.
func TestDamagedReputationEntriesAreLogged(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, reputed)
	writeLists(t, dir, map[string][]string{"ip_lists.reputation": {`{"pfB_A_v4": {`}})
	logged := 0
	l := &Log{Config: Config{DBDir: dir, CCDir: filepath.Join(dir, "cc"), Logf: func(string, ...any) { logged++ }}}
	if got := l.Check(Logged{Action: firewall.Block, List: "pfB_A_v4", Feed: "A1_v4", Entry: "192.0.2.0/24", Address: netip.MustParseAddr("192.0.2.9")}); !got.Listed || logged != 1 {
		t.Errorf("%+v with %d lines logged, want it listed and one line", got, logged)
	}
}
