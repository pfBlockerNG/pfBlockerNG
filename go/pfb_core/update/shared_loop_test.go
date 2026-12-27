package update

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Whole Updates with shared feeds (issue #6119), each compared with the Update that today's settings make of the same data.

// feedID is the id the conversion gives the feed or Custom Source name of a type.
func feedID(kind, name string) string {
	h := fmt.Sprintf("%x", sha256.Sum256([]byte(kind+"/"+name)))
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func copied[T any](t *testing.T, v T) T {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// converted is conf, settings with the feeds in their groups, as the shared feeds that the upgrade makes of them: a feed for each row and
// each Custom List, a Whois feed as a Custom Source, an entry for each country, and for the categories of a provider a group of its title.
func converted(t *testing.T, conf map[string]map[string]any) map[string]map[string]any {
	t.Helper()
	out := copied(t, conf)
	if _, shared := out["feeds/ipv4"]["feeds"]; shared {
		return out
	}
	move := func(from, to map[string]any, fields ...string) {
		for _, f := range fields {
			if v, ok := from[f]; ok {
				to[f] = v
			}
		}
	}
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		feeds, groups := []any{}, []any{}
		if p := out["schedule"]; kind == "dnsbl" && p["categoryUpdates"] == true {
			for _, r := range rows(p["categoryProviders"]) {
				entries := []any{}
				for _, c := range strings.Split(str(r, "categories"), ",") {
					named("dnsbl:category-"+str(r, "id")+"-"+strings.ReplaceAll(c, "-", "_"), "blacklist:"+str(r, "id")+":"+c)
					entries = append(entries, map[string]any{"kind": "category", "ref": str(r, "id") + "/" + c})
				}
				groups = append(groups, map[string]any{"name": str(r, "title"), "action": "unbound", "entries": entries})
			}
		}
		for _, g := range rows(out["feeds/"+kind]["groups"]) {
			entries := []any{}
			for _, row := range rows(g["feeds"]) {
				earlier := kind + ":" + str(row, "header")
				if kind != "dnsbl" {
					earlier += "_" + short(kind)
				}
				if own := map[string]string{"geoip": "country", "asn": "asn"}[str(row, "format")]; own != "" {
					ref, _, _ := strings.Cut(str(row, "url"), " ")
					named(kind+":"+own+"-"+ref, earlier)
					entries = append(entries, map[string]any{"kind": own, "ref": ref, "name": str(row, "header")})
					continue
				}
				feed := map[string]any{"id": feedID(kind, str(row, "header")), "name": str(row, "header")}
				named(kind+":"+str(feed, "id"), earlier)
				if str(row, "format") == "whois" {
					feed["typed"], feed["text"], feed["updateFrequency"] = true, str(row, "url"), "Weekly"
					feeds, entries = append(feeds, feed), append(entries, map[string]any{"ref": feed["id"]})
					continue
				}
				move(row, feed, "format", "url", "credentials", "credential", "basicUser", "basicPassword", "headers", "preScript", "postScript")
				if s := str(row, "state"); s != "" && s != "disabled" {
					feed["state"] = s
				}
				move(g, feed, "updateFrequency", "bindAddress", "bindAddressV6")
				entry := map[string]any{"ref": feed["id"], "enabled": str(row, "state") != "disabled"}
				move(row, entry, "action")
				feeds, entries = append(feeds, feed), append(entries, entry)
			}
			if text := str(g, "customList"); text != "" {
				name := str(g, "name") + "_custom"
				named(kind+":"+feedID(kind, name), "custom:"+kind+":"+str(g, "name"))
				feeds = append(feeds, map[string]any{"id": feedID(kind, name), "name": name, "typed": true, "text": text, "updateFrequency": "Weekly"})
				entries = append(entries, map[string]any{"ref": feedID(kind, name)})
			}
			group := map[string]any{"entries": entries}
			move(g, group, "name", "action", "listClass", "statesRemoval", "suppressionCidr")
			groups = append(groups, group)
		}
		out["feeds/"+kind] = map[string]any{"feeds": feeds, "groups": groups}
	}
	delete(out["schedule"], "groups")
	for _, p := range rows(out["schedule"]["categoryProviders"]) {
		delete(p, "categories")
	}
	delete(out["policy/dnsbl"], "blacklistLogging")
	return out
}

// useShared has the loop of fx read the settings of fx as shared feeds from here on.
func (fx *loopFixture) useShared(t *testing.T) {
	t.Helper()
	fx.settings = converted(t, fx.settings)
	fx.reply(t)
}

// result is what an Update made, by names that both kinds of settings have: the bodies the store holds, the DNSBL feeds, the lists of the
// class folders, and the failures left open.
func (fx *loopFixture) result(t *testing.T) map[string]any {
	t.Helper()
	out := map[string]any{}
	store := fx.storeOf()
	ids, err := store.IDs("")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if id != dnsbl.ManifestID {
			out[id] = storeMembers(t, store, id)
			continue
		}
		for _, row := range manifest(t, store)["feed"] {
			for _, gone := range []string{"digest", "generation"} {
				delete(row, gone)
			}
			out["feed "+row["group"].(string)+" "+row["feed"].(string)] = row
		}
	}
	for _, class := range classes {
		files, err := filepath.Glob(filepath.Join(fx.db, class, "*.txt"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			out[class+"/"+feedName(strings.TrimSuffix(filepath.Base(f), ".txt"))] = string(b)
		}
	}
	failures, err := ReadFailures(fx.state)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range failures {
		out["failure "+f.Code+" of "+f.Feed+f.Group] = fmt.Sprintf("%s %s %v", f.Stage, f.Message, f.Params)
	}
	return out
}

// Scenario: the upgrade changes no list
// GIVEN feeds, Custom Lists, a Whois feed, countries, continents and categories in groups of every action, a feed that fails, and De-Duplication,
// Suppression, DNSBLIP and the combined lists on
// WHEN the same Updates run on today's settings and on the shared feeds made of them: the first one, one after a source changed, and one
// after a group left
// THEN the store, the DNSBL feeds, the lists and the failures are the same each time.
func TestSharedFeedsGiveTheListsOfTodaysSettings(t *testing.T) {
	old := loopLookup
	t.Cleanup(func() { loopLookup = old })
	loopLookup = func(_ context.Context, network, _ string) ([]netip.Addr, error) {
		if network == "ip4" {
			return []netip.Addr{netip.MustParseAddr("93.184.223.1")}, nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	}
	results := map[bool][]map[string]any{}
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			fx := newLoopFixture(t)
			fx.everySetKind(t)
			cc := filepath.Join(fx.geoip, "cc")
			ut1 := filepath.Join(fx.db, "ut1")
			mkdirs(t, cc, ut1)
			for path, text := range map[string]string{
				filepath.Join(cc, ".geoip_isos"): "ZA\nFR\nNL\n", filepath.Join(cc, "ZA_v4.txt"): "93.184.220.0/24\n", filepath.Join(cc, "ZA_v6.txt"): "2606:4700:1::/48\n",
				filepath.Join(cc, "FR_v4.txt"): "93.184.221.0/24\n", filepath.Join(cc, "NL_v4.txt"): "93.0.0.0/9\n",
				filepath.Join(ut1, "ut1_games"): "games.example\nmore.games.example\n", filepath.Join(ut1, "ut1_mixed_adult"): "adult.example\n",
				filepath.Join(fx.src, "W.txt"): "20.0.0.0/8\n93.184.216.1\n21.1.1.1\n", filepath.Join(fx.src, "P.txt"): "ads.example\n",
			} {
				touch(t, path, text)
			}
			fx.asns(t, "7")
			row := func(header, format, url string) map[string]any {
				return map[string]any{"header": header, "state": "enabled", "format": format, "url": url}
			}
			local := func(name string) string { return "file://" + filepath.Join(fx.src, name+".txt") }
			fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any),
				map[string]any{"name": "Wide", "action": "Deny_Both", "listClass": "deny", "updateFrequency": "01hour", "suppressionCidr": 12, "customList": "22.0.0.0/8\n93.184.216.1",
					"feeds": []any{row("W", "auto", local("W")), row("NL", "geoip", "NL"), row("Example", "asn", "AS64500 Example"), row("Who", "whois", "www.example.com"), row("Lost", "auto", local("Lost"))}},
				map[string]any{"name": "Leaves", "action": "Deny_Both", "listClass": "deny", "updateFrequency": "01hour", "customList": "23.1.1.1"})
			permit := row("P", "auto", local("P"))
			permit["action"] = "permit"
			fx.settings["feeds/dnsbl"]["groups"] = append(fx.settings["feeds/dnsbl"]["groups"].([]any),
				map[string]any{"name": "Pass", "action": "unbound", "updateFrequency": "01hour", "feeds": []any{permit}, "customList": "typed.example\n||abp.example^"})
			fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryFrequency": "Weekly", "categoryProviders": []any{
				map[string]any{"id": "ut1", "title": "UT1", "selected": true, "categories": "games,mixed-adult", "feed": "https://example.org/ut1"}}}
			fx.settings["ingest"]["suppression"] = true
			fx.settings["ingest"]["suppressionCidrV4"] = 16
			fx.settings["policy/ip"]["suppressionV4"] = []any{map[string]any{"cidr": "21.1.1.0/24"}}
			today := fx.settings
			set := func() {
				if fx.settings = today; shared {
					fx.settings = converted(t, today)
				}
				fx.reply(t)
			}
			if shared {
				fx.useShared(t)
			}
			update := func() {
				t.Helper()
				if _, err := fx.run(t, manual()); err != nil {
					t.Fatal(err)
				}
				results[shared] = append(results[shared], fx.result(t))
			}
			set()
			update()
			touch(t, filepath.Join(fx.src, "W.txt"), "20.0.0.0/8\n21.1.1.1\n24.1.1.1\n")
			touch(t, filepath.Join(fx.src, "D.txt"), "other.example\n")
			update()
			today = copied(t, today)
			today["feeds/ipv4"]["groups"] = slices.DeleteFunc(today["feeds/ipv4"]["groups"].([]any), func(g any) bool { return g.(map[string]any)["name"] == "Leaves" })
			set()
			update()
		})
	}
	if len(results[true]) != len(results[false]) {
		t.Fatalf("%d Updates with shared feeds and %d without ended: there is nothing to compare", len(results[true]), len(results[false]))
	}
	if got := results[true][0]["deny/Who_v4"]; got != "93.184.223.1\n" {
		t.Errorf("the list of the Whois feed = %q: that both agree shows nothing", got)
	}
	for i, want := range results[false] {
		got := results[true][i]
		if len(want) < 40 {
			t.Errorf("Update %d made %d things: that both agree shows little", i+1, len(want))
		}
		for _, key := range slices.Sorted(maps.Keys(want)) {
			if !reflect.DeepEqual(got[key], want[key]) {
				t.Errorf("Update %d, %s:\n shared %v\n today  %v", i+1, key, got[key], want[key])
			}
			delete(got, key)
		}
		for _, key := range slices.Sorted(maps.Keys(got)) {
			t.Errorf("Update %d, %s: only with shared feeds: %v", i+1, key, got[key])
		}
	}
}
