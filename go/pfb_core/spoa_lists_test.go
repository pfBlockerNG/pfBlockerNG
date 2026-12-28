package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// spoaListFiles writes the list files under a new database folder, by "<class>/<name>.txt".
func spoaListFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	db := t.TempDir()
	for name, text := range files {
		writeFile(t, filepath.Join(db, name), text)
	}
	return db
}

// spoaWith is the settings of a SPOA that answers from the lists under the alias filter.
func spoaWith(filter string) map[string]map[string]any {
	return map[string]map[string]any{"spoa": {"enabled": true, "aliases": filter}}
}

// spoaBlock is the alias txn.pfb.alias names for ip, "" when HAProxy is told that no list blocks it; alias: the message's argument.
func spoaBlock(t *testing.T, eng *spoaEngine, ip, alias string) string {
	t.Helper()
	args := []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr(ip))}}
	if alias != "" {
		args = append(args, spoa.KV{Key: "alias", Value: spoa.StringValue(alias)})
	}
	acts, blocked, err := eng.Handle(context.Background(), []spoa.Message{{Name: "pfb-check", Args: args}})
	v := actionVars(acts)
	if err != nil || blocked != v["blocked"].Bool {
		t.Fatalf("Handle(%s, alias %q) = blocked %t, %+v, %v; want txn.pfb.blocked to say the same", ip, alias, blocked, v, err)
	}
	if !blocked {
		return ""
	}
	if v["alias"].String == "" {
		t.Fatalf("Handle(%s, alias %q) blocks and names no alias: %+v", ip, alias, v)
	}
	return v["alias"].String
}

// GIVEN the lists of deny, permit, match and native groups WHEN the alias filter, or HAProxy's alias argument, names them THEN only the Deny
// group's addresses are blocked, also one that a permit list holds too: the filter selects Deny lists (#4391).
func TestASPOAFilterBlocksNothingThatNoDenyListHolds(t *testing.T) {
	db := spoaListFiles(t, map[string]string{
		"deny/Bad.Feed_v4.txt":        "198.51.100.0/24\n",
		"permit/Partners.Feed_v4.txt": "203.0.113.5\n198.51.100.7\n",
		"match/Seen.Feed_v4.txt":      "203.0.113.6\n",
		"native/Plain.Feed_v4.txt":    "203.0.113.7\n",
	})
	for _, filter := range []string{"", "pfB_Bad_v4,pfB_Partners_v4,pfB_Seen_v4,pfB_Plain_v4"} {
		t.Run("filter "+filter, func(t *testing.T) {
			eng, _, _ := spoaOver(t, db, &csBackend{values: spoaWith(filter)})
			eng.Reload()
			for _, alias := range []string{"", "pfB_Partners_v4", "pfB_Seen_v4", "pfB_Plain_v4"} {
				for _, ip := range []string{"203.0.113.5", "203.0.113.6", "203.0.113.7"} {
					if got := spoaBlock(t, eng, ip, alias); got != "" {
						t.Errorf("%s with alias %q is blocked by %s; want it not blocked: no Deny list holds it", ip, alias, got)
					}
				}
			}
			if got := spoaBlock(t, eng, "198.51.100.7", ""); got != "pfB_Bad_v4" {
				t.Errorf("198.51.100.7, in a Deny list and a permit list, is blocked by %q; want pfB_Bad_v4", got)
			}
		})
	}
}

// GIVEN the lists of a Deny group with a Custom Source, and DNSBLIP's lists WHEN SPOA answers, with no filter, under one that names their pf aliases
// and for a message that asks for one of them THEN each address is blocked by the pf alias that holds it (#4391).
func TestSPOANamesACustomSourceAndDNSBLIPByTheirPFAliases(t *testing.T) {
	db := spoaListFiles(t, map[string]string{
		"deny/Foo.Feed_v4.txt":       "198.51.100.1\n",
		"deny/Foo.Foo_custom_v4.txt": "198.51.100.2\n",
		"deny/DNSBLIP_v4.txt":        "198.51.100.3\n",
		"deny/DNSBLIP_v6.txt":        "2001:db8::3\n",
		"deny/pfB_Africa_v4.txt":     "198.51.100.5\n",
		"deny/Own.Aliased_v4.txt":    "198.51.100.6\n",
		"deny/Other.Other_v4.txt":    "198.51.100.4\n",
	})
	want := map[string]string{"198.51.100.1": "pfB_Foo_v4", "198.51.100.2": "pfB_Foo_v4", "198.51.100.3": "pfB_DNSBLIP_v4", "2001:db8::3": "pfB_DNSBLIP_v6",
		"198.51.100.5": "pfB_Africa_v4", "198.51.100.6": "pfB_Own_v4"}
	for filter, other := range map[string]string{"": "pfB_Other_v4", "pfB_Foo_v4,pfB_DNSBLIP_v4,pfB_DNSBLIP_v6,pfB_Africa_v4,pfB_Own_v4": ""} {
		t.Run("filter "+filter, func(t *testing.T) {
			eng, _, _ := spoaOver(t, db, &csBackend{values: spoaWith(filter)})
			eng.Reload()
			for ip, alias := range want {
				for _, asked := range []string{"", alias} {
					if got := spoaBlock(t, eng, ip, asked); got != alias {
						t.Errorf("%s with alias %q is blocked by %q, want %q", ip, asked, got, alias)
					}
				}
			}
			if got := spoaBlock(t, eng, "198.51.100.4", ""); got != other {
				t.Errorf("198.51.100.4 is blocked by %q, want %q", got, other)
			}
		})
	}
}

// GIVEN a filter that names a feed, alone or as the list of one address family, which was its whole name before issue #6119 WHEN SPOA answers THEN
// that list's addresses are blocked, and no other's.
func TestASPOAFilterNamesAFeed(t *testing.T) {
	db := spoaListFiles(t, map[string]string{"deny/Edge.Threats_v4.txt": "198.51.100.1\n", "deny/Edge.Threats_v6.txt": "2001:db8::1\n", "deny/Edge.Other_v4.txt": "198.51.100.2\n"})
	for filter, want := range map[string][]string{"Threats": {"pfB_Edge_v4", "pfB_Edge_v6", ""}, "Threats_v4": {"pfB_Edge_v4", "", ""}} {
		eng, _, _ := spoaOver(t, db, &csBackend{values: spoaWith(filter)})
		eng.Reload()
		for i, ip := range []string{"198.51.100.1", "2001:db8::1", "198.51.100.2"} {
			if got := spoaBlock(t, eng, ip, ""); got != want[i] {
				t.Errorf("filter %s: %s is blocked by %q, want %q", filter, ip, got, want[i])
			}
		}
	}
}

// GIVEN feeds whose names look like another list's file name, and one that two groups use WHEN SPOA answers THEN each list keeps its own pf
// alias: the one of its group (#4391).
func TestAFeedNameTakesNoOtherListsAlias(t *testing.T) {
	db := spoaListFiles(t, map[string]string{
		"deny/DNSBLIP_v4.txt":           "198.51.100.1\n",
		"deny/One.DNSBLIP_v4_v4.txt":    "198.51.100.2\n",
		"deny/Foo.Foo_custom_v4.txt":    "198.51.100.3\n",
		"deny/Two.Foo_custom_v4_v4.txt": "198.51.100.4\n",
		"deny/Three.Baz_custom_v4.txt":  "198.51.100.5\n",
		"deny/Foo.Both_v4.txt":          "198.51.100.6\n",
		"deny/Two.Both_v4.txt":          "198.51.100.7\n",
	})
	eng, _, _ := spoaOver(t, db, &csBackend{values: spoaWith("")})
	eng.Reload()
	for ip, want := range map[string]string{"198.51.100.1": "pfB_DNSBLIP_v4", "198.51.100.2": "pfB_One_v4", "198.51.100.3": "pfB_Foo_v4",
		"198.51.100.4": "pfB_Two_v4", "198.51.100.5": "pfB_Three_v4", "198.51.100.6": "pfB_Foo_v4", "198.51.100.7": "pfB_Two_v4"} {
		if got := spoaBlock(t, eng, ip, want); got != want {
			t.Errorf("%s with alias %q is blocked by %q, want %s", ip, want, got, want)
		}
	}
}

// spoaLogged is an engine over db and b's settings, which follows nothing on its own, and the lines it logs.
func spoaLogged(t *testing.T, db string, b *csBackend) (*spoaEngine, *[]string) {
	t.Helper()
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	lines := &[]string{}
	eng := newSPOAEngine(context.Background(), db, nil, func(format string, a ...any) { *lines = append(*lines, fmt.Sprintf(format, a...)) })
	eng.store = st
	return eng, lines
}

// unopenable puts a link to itself at path, which nobody, root included, can open.
func unopenable(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(path), path); err != nil {
		t.Fatal(err)
	}
}

// GIVEN lists SPOA answers from WHEN a reload cannot read their folder, or one list in it THEN SPOA answers on from the lists it has,
// its status shows no reload, and the log says what could not be read; the next reload that can read them is served (#4391).
func TestAReloadThatCannotReadTheListsKeepsTheLastOnes(t *testing.T) {
	for _, unreadable := range []string{"deny", "deny/B_v4.txt"} {
		t.Run(unreadable, func(t *testing.T) {
			db := spoaListFiles(t, map[string]string{"deny/A_v4.txt": "198.51.100.1\n", "deny/B_v4.txt": "198.51.100.2\n"})
			eng, logged := spoaLogged(t, db, &csBackend{values: spoaWith("")})
			eng.Reload()
			if st := eng.status(); st.Generation != 1 || st.EntriesV4 != 2 {
				t.Fatalf("the first reload = %+v; want generation 1 with 2 addresses", st)
			}
			path := filepath.Join(db, unreadable)
			unopenable(t, path)
			if s := eng.Reload(); s != nil {
				t.Errorf("the reload published generation %d with %d addresses, want none published", s.generation, s.entriesV4)
			}
			if st := eng.status(); st.Generation != 1 || st.EntriesV4 != 2 {
				t.Errorf("status generation %d, %d addresses; want still 1 and 2", st.Generation, st.EntriesV4)
			}
			for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
				if spoaBlock(t, eng, ip, "") == "" {
					t.Errorf("%s is not blocked any more, want it blocked as before the failed reload", ip)
				}
			}
			if !slices.ContainsFunc(*logged, func(l string) bool { return strings.Contains(l, path) }) {
				t.Errorf("logged %q, want a line that names %s", *logged, path)
			}

			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(db, "deny", "B_v4.txt"), "198.51.100.3\n")
			eng.Reload()
			if spoaBlock(t, eng, "198.51.100.3", "") == "" || spoaBlock(t, eng, "198.51.100.2", "") != "" || eng.status().Generation != 2 {
				t.Errorf("once the lists can be read again: %+v; want generation 2, from the new lists", eng.status())
			}
		})
	}
}

// GIVEN lists that cannot be read WHEN the alias filter changes THEN the lists served stay, and the next settings change, though it
// changes nothing of SPOA's, has the new filter served once they can be read (#4391).
func TestASPOAFilterChangeThatCannotReadTheListsIsTriedAgain(t *testing.T) {
	db := spoaListFiles(t, map[string]string{"deny/A_v4.txt": "198.51.100.1\n", "deny/B_v4.txt": "198.51.100.2\n"})
	b := &csBackend{values: spoaWith("")}
	eng, _ := spoaLogged(t, db, b)
	eng.Reload()
	setSettings(b, spoaWith("pfB_A_v4"))
	if _, err := eng.store.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(db, "deny", "A_v4.txt")
	unopenable(t, list)
	eng.follow()
	if spoaBlock(t, eng, "198.51.100.1", "") == "" {
		t.Error("198.51.100.1 is not blocked while the lists cannot be read, want the last lists served")
	}
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	writeFile(t, list, "198.51.100.1\n")
	eng.follow()
	if a, other := spoaBlock(t, eng, "198.51.100.1", ""), spoaBlock(t, eng, "198.51.100.2", ""); a != "pfB_A_v4" || other != "" {
		t.Errorf("under the filter pfB_A_v4: 198.51.100.1 blocked by %q, 198.51.100.2 by %q; want pfB_A_v4 and no list", a, other)
	}
}

// GIVEN no lists served yet WHEN one of them cannot be read THEN the others are served: they block more than nothing does. A folder
// that is not there, before the first Update or after the last list went, holds no lists and is no failure (#4391).
func TestTheFirstSPOALoadServesWhatItCanRead(t *testing.T) {
	db := spoaListFiles(t, map[string]string{"deny/A_v4.txt": "198.51.100.1\n"})
	broken := filepath.Join(db, "deny", "B_v4.txt")
	unopenable(t, broken)
	eng, logged := spoaLogged(t, db, &csBackend{values: spoaWith("")})
	if s := eng.Reload(); s == nil || !eng.status().Enabled || spoaBlock(t, eng, "198.51.100.1", "") == "" {
		t.Errorf("the first load = %+v; want the list that could be read served", eng.status())
	}
	if !slices.ContainsFunc(*logged, func(l string) bool { return strings.Contains(l, broken) }) {
		t.Errorf("logged %q, want a line that names %s", *logged, broken)
	}

	// an incomplete load is no last good one: later lists replace it though B still cannot be read, at a settings change too
	writeFile(t, filepath.Join(db, "deny", "A_v4.txt"), "198.51.100.3\n")
	eng.follow()
	if spoaBlock(t, eng, "198.51.100.3", "") == "" || spoaBlock(t, eng, "198.51.100.1", "") != "" {
		t.Errorf("after the settings were followed: %+v; want A's new list served", eng.status())
	}
	writeFile(t, filepath.Join(db, "deny", "C_v4.txt"), "198.51.100.4\n")
	if s := eng.Reload(); s == nil || spoaBlock(t, eng, "198.51.100.4", "") == "" {
		t.Errorf("after the next Update: %+v; want C served", eng.status())
	}

	if err := os.RemoveAll(filepath.Join(db, "deny")); err != nil {
		t.Fatal(err)
	}
	*logged = nil
	if s := eng.Reload(); s == nil || s.entriesV4 != 0 || len(*logged) != 0 {
		t.Errorf("without a deny folder: %+v, logged %q; want an empty tree and nothing logged", s, *logged)
	}
}
