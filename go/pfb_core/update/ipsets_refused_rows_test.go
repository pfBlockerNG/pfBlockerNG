package update

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// The rows whose network the address guard refuses (issue #5132).

// Scenario Outline: a network Core refuses is left out alone
// GIVEN a feed whose rows hold a network Core does not publish, or would make one together, and another feed's address
// WHEN the sets are built with CIDR Aggregation on
// THEN the group's table, DNSBLIP's, the continent's and the combined one hold every row Core publishes, and an issue names the other.
func TestARefusedNetworkIsLeftOutAlone(t *testing.T) {
	t.Parallel()
	for class, action := range map[string]string{"deny": "Deny_Both", "permit": "Permit_Both", "match": "Match_Both", "native": "Alias_Native"} {
		for _, c := range []struct {
			name, rows string
			want       []string
		}{
			{"the whole IPv4 space", "1.2.3.4/0\n5.6.7.8\n", []string{"5.6.7.8"}},
			{"two halves of it", "1.2.3.4/1\n128.0.0.0/1\n5.6.7.8\n", []string{"128.0.0.0/1", "5.6.7.8"}},
			{"a neighbour of 0.0.0.0/8", "0.0.0.0/8\n1.0.0.0/8\n", []string{"1.0.0.0/8"}},
		} {
			s := ipTree(t)
			parsed(t, s, "A_v4", c.rows)
			dnsblip, continent := filepath.Join(t.TempDir(), "DNSBLIP_v4.txt"), filepath.Join(s.Folders[class], "pfB_Asia_v4.txt")
			touch(t, dnsblip, c.rows)
			touch(t, continent, c.rows)
			settings := ipSettings([]any{group("G", action, class, "A")}, nil)
			settings["policy/ip"] = map[string]any{"aggregate": true, "aggregates": []any{map[string]any{"class": class}}}
			set := func(alias, name, path string) []GeoSet {
				return []GeoSet{{Alias: alias, Group: name, Family: "ipv4", Action: action, ListClass: class, Path: path, Changed: true}}
			}
			out := build(t, s, IPInput{Settings: settings, GeoSets: set("pfB_Asia_v4", "Asia", continent), DNSBLIP: set("DNSBLIP_v4", "DNSBLIP", dnsblip)})
			for _, id := range []string{"ip-set/G/ipv4", "ip-set/Asia/ipv4", "ip-set/DNSBLIP/ipv4", "ip-aggregate/" + class + "/ipv4"} {
				if got := body(t, s.Store, id); !slices.Equal(got, c.want) {
					t.Errorf("%s, %s, %s: expected %q, actual %q", class, c.name, id, c.want, got)
				}
				if !slices.ContainsFunc(out.Issues, func(i apply.Issue) bool { return i.Resource == id && i.Code == "member_refused" }) {
					t.Errorf("%s, %s, %s: expected an issue that names the row left out, actual %+v", class, c.name, id, out.Issues)
				}
			}
		}
	}
}

// Scenario Outline: a row whose network Core refuses changes nothing but itself
// GIVEN a Deny feed, a custom list or a continent that holds such a row beside an address, and a later group's address inside it
// WHEN the sets are built with De-Duplication, Suppression of another address inside it and an unlock of the later address, CIDR
// Aggregation off or on
// THEN each table and the combined one hold their addresses alone, the list does not hold the row, the unlocked address is open,
// and one issue of each table names the row.
func TestARefusedRowChangesNothingButItself(t *testing.T) {
	t.Parallel()
	for _, agg := range []bool{false, true} {
		for _, holder := range []string{"feed", "custom", "continent"} {
			for _, c := range []struct{ family, row, own, later, open, hole string }{
				{"ipv4", "1.2.3.4/0", "198.51.100.1", "5.6.7.8", "5.6.7.9", "9.9.9.9/32"},
				{"ipv4", "1.2.3.4/1", "198.51.100.1", "5.6.7.8", "5.6.7.9", "9.9.9.9/32"},
				{"ipv4", "1.2.3.4/07", "198.51.100.1", "1.6.7.8", "1.6.7.9", "1.9.9.9/32"},
				{"ipv4", "0.0.0.0/8", "1.0.0.0/8", "5.6.7.8", "5.6.7.9", "9.9.9.9/32"},
				{"ipv6", "2001:db8::/0", "2001:db8:1::1", "2001:db8::1", "2001:db8::9", "2001:db8::f/128"},
				{"ipv6", "2001:db8::/2", "2001:db8:1::1", "2001:db8::1", "2001:db8::9", "2001:db8::f/128"},
				{"ipv6", "1::/15", "2001:db8:1::1", "2001:db8::1", "2001:db8::9", "2001:db8::f/128"},
				{"ipv6", "::/127", "::2/127", "2001:db8::1", "2001:db8::9", "2001:db8::f/128"},
			} {
				s := ipTree(t)
				suffix := "_" + short(c.family)
				first, later := group("G", "Deny_Both", "deny"), group("H", "Deny_Both", "deny", "B")
				var geo []GeoSet
				id, list, path := "ip-set/G/"+c.family, "A"+suffix, filepath.Join(s.Folders["deny"], "pfB_Asia"+suffix+".txt")
				switch holder {
				case "feed":
					first = group("G", "Deny_Both", "deny", "A")
				case "custom":
					first["customList"], list = "x", "G_custom"+suffix
				case "continent":
					id, list = "ip-set/Asia/"+c.family, ""
					touch(t, path, c.row+"\n"+c.own+"\n")
					geo = []GeoSet{{Alias: "pfB_Asia" + suffix, Group: "Asia", Family: c.family, Action: "Deny_Both", ListClass: "deny", Path: path, Changed: true}}
				}
				if list != "" {
					parsed(t, s, list, c.row+"\n"+c.own+"\n")
				}
				parsed(t, s, "B"+suffix, c.later+"\n"+c.open+"\n")
				groups := map[string][]any{c.family: {first, later}}
				settings := ipSettings(groups["ipv4"], groups["ipv6"])
				settings["policy/ip"] = map[string]any{"dedup": true, "aggregate": agg, "aggregates": []any{map[string]any{"class": "deny"}},
					"suppression" + strings.ToUpper(short(c.family)): []any{map[string]any{"cidr": c.hole}}}
				out := build(t, s, IPInput{Settings: settings, GeoSets: geo, Holes: []IPHole{{Address: c.open, Table: "pfB_H" + suffix, Expires: 1}}})
				name := fmt.Sprintf("CIDR Aggregation %v, %s, %s", agg, holder, c.row)
				both := []string{c.own, c.later}
				slices.Sort(both)
				for id, want := range map[string][]string{id: {c.own}, "ip-set/H/" + c.family: {c.later}, "ip-aggregate/deny/" + c.family: both} {
					if got := body(t, s.Store, id); !slices.Equal(got, want) {
						t.Errorf("%s, %s: expected %q, actual %q", name, id, want, got)
					}
				}
				if list != "" {
					if b, _ := os.ReadFile(filepath.Join(s.Folders["deny"], "G."+list+".txt")); strings.Contains(string(b), "/0") || strings.Count(string(b), "\n") != 1 {
						t.Errorf("%s: expected the list to hold %s alone, actual %q", name, c.own, b)
					}
				}
				msg := fmt.Sprintf("1 rows are left out, being no address or prefix Core publishes, the first %q", c.row)
				for _, id := range []string{id, "ip-aggregate/deny/" + c.family} {
					n := 0
					for _, i := range out.Issues {
						if i.Resource == id && i.Code == "member_refused" && i.Message == msg {
							n++
						}
					}
					if n != 1 {
						t.Errorf("%s, %s: expected one issue %q, actual %+v", name, id, msg, out.Issues)
					}
				}
			}
		}
	}
}
