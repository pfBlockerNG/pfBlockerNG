package update

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// GIVEN feeds an Update published, and a reboot that took the database folder and the store
// WHEN a scheduled Update runs that names one feed only
// THEN the feeds it does not fetch keep their last lists too.
func TestAnUpdateOfOneFeedAfterARebootKeepsTheOthersLists(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	fx.reboot(t)
	fx.down("A", "D", "E")
	fx.serve("B", "93.184.217.2\n")
	fx.update(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}})
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.2")
	fx.want(t, dnsbl.FeedPrefix+"D", "ads.example")
	fx.want(t, dnsbl.FeedPrefix+"E", "more.example")
}

// The copies are on the disk a RAM-disk box spares: WHEN no list changed THEN an Update writes none again, and WHEN one did THEN
// it writes that one.
func TestOnlyAChangedListIsCopiedAgain(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	stat := func(list string) os.FileInfo {
		t.Helper()
		info, err := os.Stat(filepath.Join(fx.state, "lists", list))
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	lists := []string{"ip/A_v4.parsed.ip", "ip/B_v4.parsed.ip", "dnsbl/D.parsed.ndjson", "dnsbl/D.parsed.v4.ip"}
	before := map[string]os.FileInfo{}
	for _, l := range lists {
		before[l] = stat(l)
	}
	fx.update(t, manual())
	for _, l := range lists {
		if !os.SameFile(before[l], stat(l)) {
			t.Errorf("%s was written again, though its list did not change", l)
		}
	}
	fx.serve("A", "93.184.216.9\n")
	fx.update(t, Request{Trigger: "manual", Scope: "both", Force: "download"})
	if os.SameFile(before["ip/A_v4.parsed.ip"], stat("ip/A_v4.parsed.ip")) {
		t.Error("A's copy was not written again, though its list changed")
	}
	fx.reboot(t)
	fx.down("A")
	fx.update(t, manual())
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.9", "93.184.217.1")
}

// WHEN the copies cannot be written THEN the Update publishes the lists all the same, and reports it for each kind.
func TestListsThatCannotBeKeptAreReportedAndTheUpdateGoesOn(t *testing.T) {
	fx := newLostListsFixture(t)
	touch(t, filepath.Join(fx.state, "lists"), "a file, so no folder can be made")
	fx.update(t, manual())
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	fx.want(t, dnsbl.FeedPrefix+"D", "ads.example")
	issues, _ := json.Marshal(fx.request(t)["issues"])
	for _, resource := range []string{"dnsbl/feeds", "ip-set/feeds"} {
		if !strings.Contains(string(issues), `"resource":"`+resource+`"`) {
			t.Errorf("issues = %s, want %s among them", issues, resource)
		}
	}
}

// GIVEN a reboot that took the feed folder
// WHEN a feed is fetched again but holds no domain (an error page)
// THEN its last rows stay, as they do while its files are there, and so does their copy.
func TestAFeedFetchedWithNoDomainAfterARebootKeepsItsLastRows(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	for range 2 {
		fx.reboot(t)
		fx.serve("D", "# nothing today\n")
		fx.update(t, manual())
		fx.want(t, dnsbl.FeedPrefix+"D", "ads.example")
	}
}

// WHEN the copy of a feed that cannot be fetched is damaged THEN that feed alone is missing, and it is reported.
func TestADamagedCopyCostsItsOwnFeedAlone(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	for _, list := range []string{"dnsbl/D.parsed.ndjson", "ip/A_v4.parsed.ip"} {
		touch(t, filepath.Join(fx.state, "lists", list), "no gzip")
	}
	fx.reboot(t)
	fx.down("A", "D", "E")
	fx.update(t, manual())
	if ids, err := fx.storeOf().IDs(dnsbl.FeedPrefix); err != nil || !slices.Equal(ids, []string{dnsbl.FeedPrefix + "E"}) {
		t.Errorf("DNSBL feeds published = %q, %v; want E alone", ids, err)
	}
	fx.want(t, dnsbl.FeedPrefix+"E", "more.example")
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.217.1")
	if issues, _ := json.Marshal(fx.request(t)["issues"]); strings.Count(string(issues), `"code":"feed_lists_not_kept"`) != 2 {
		t.Errorf("issues = %s, want one for each kind's damaged copy", issues)
	}
}

// GIVEN a feed past the retry cap of failed downloads, which clears its fail marker, after a reboot took its files
// WHEN its server is back THEN the next manual Update fetches it: a list put back from its copy is no fetched feed.
func TestAFeedPastTheRetryCapIsFetchedAgainOnceItsServerIsBack(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.settings["ingest"]["skipFeedLimit"] = 1
	fx.reply(t)
	fx.update(t, manual())
	fx.reboot(t)
	fx.down("A", "D")
	marker := filepath.Join(fx.db, "original", "A_v4.fail")
	fx.update(t, manual())
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("A's fail marker after its first failure: %v, want it there", err)
	}
	fx.update(t, manual())
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("A's fail marker: %v, want none past the retry cap", err)
	}
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	fx.serve("A", "93.184.216.3\n")
	fx.serve("D", "back.example\n")
	fx.update(t, manual())
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.3", "93.184.217.1")
	fx.want(t, dnsbl.FeedPrefix+"D", "back.example")
}

// GIVEN a reboot that took the database folder
// WHEN an Update of the IP lists alone runs THEN DNSBLIP, which only a DNSBL build makes, is what the last one made.
func TestAnIPUpdateAfterARebootKeepsDNSBLIP(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	fx.reboot(t)
	fx.update(t, Request{Trigger: "manual", Scope: "ip"})
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	if ids, err := fx.storeOf().IDs("ip-set/DNSBLIP/"); err != nil || len(ids) == 0 {
		t.Fatalf("DNSBLIP's sets = %q, %v; want them published", ids, err)
	}
	fx.want(t, "ip-set/DNSBLIP/ipv4", "151.101.1.7")
}

// DNSBLIP's IPv6 addresses come from a list of their own, which is kept as the others are.
func TestAFeedsIPv6AddressesStayInDNSBLIPAfterAReboot(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.serve("D", "ads.example\n2606:4700::5\n")
	fx.update(t, manual())
	fx.want(t, "ip-set/DNSBLIP/ipv6", "2606:4700::5")
	fx.reboot(t)
	fx.down("D")
	fx.update(t, manual())
	fx.want(t, "ip-set/DNSBLIP/ipv6", "2606:4700::5")
}

// GIVEN Kill States on and a Permit group with a custom list, and a reboot that took the database folder
// WHEN an Update runs that does not build that list
// THEN the connections to its addresses are still left alone.
func TestAPermitListIsExemptFromKillStatesAfterAReboot(t *testing.T) {
	for name, req := range map[string]Request{
		"one feed": {Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}},
		"DNSBL":    {Trigger: "manual", Scope: "dnsbl"},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newLostListsFixture(t)
			fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "Good",
				"action": "Permit_Both", "listClass": "permit", "updateFrequency": "01hour", "customList": "93.184.223.2"})
			k := fx.killStates(t)
			fx.update(t, manual())
			fx.reboot(t)
			fx.update(t, req)
			sent := k.sent("exempt")
			if len(sent) != 2 {
				t.Fatalf("kill-listed was asked %d times, want once for each Update", len(sent))
			}
			for i, exempt := range sent {
				if !slices.Contains(exempt, "93.184.223.2") {
					t.Errorf("Update %d exempts %q, want the Permit list's 93.184.223.2 too", i+1, exempt)
				}
			}
		})
	}
}

// WHEN an Update was stopped while it wrote a copy THEN the next one removes what it left.
func TestAHalfWrittenCopyIsRemoved(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	left := filepath.Join(fx.state, "lists", "ip", ".kept-123")
	touch(t, left, "half")
	fx.update(t, manual())
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Errorf("the half-written copy: %v, want it gone", err)
	}
}

// GIVEN a feed put back after a reboot, as its server is down
// WHEN it is removed, and configured again while its server is still down
// THEN nothing of its old list comes back, as without the reboot.
func TestAFeedRemovedAfterItWasPutBackLeavesNoList(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	fx.reboot(t)
	fx.down("A", "D")
	fx.update(t, manual())
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	fx.configure(t, []string{"B"}, []string{"E"})
	fx.update(t, manual())
	fx.configure(t, []string{"A", "B"}, []string{"D", "E"})
	fx.update(t, manual())
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.217.1")
	if ids, err := fx.storeOf().IDs(dnsbl.FeedPrefix); err != nil || !slices.Equal(ids, []string{dnsbl.FeedPrefix + "E"}) {
		t.Errorf("DNSBL feeds published = %q, %v; want E alone", ids, err)
	}
}

// GIVEN feeds put back by an Update that did not run them THEN an apply fetches them, as it does a feed that has no list.
func TestAnApplyFetchesAFeedPutBack(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	fx.reboot(t)
	fx.update(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}})
	fx.serve("A", "93.184.216.3\n")
	fx.serve("D", "back.example\n")
	fx.update(t, Request{Trigger: "apply"})
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.3", "93.184.217.1")
	fx.want(t, dnsbl.FeedPrefix+"D", "back.example")
}

// A feed on Hold is downloaded once: after a reboot its list is put back, and the feed is not fetched again.
func TestAHeldFeedKeepsItsListAfterAReboot(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	fx.settings["feeds/dnsbl"]["groups"].([]any)[0].(map[string]any)["feeds"].([]any)[0].(map[string]any)["state"] = "hold"
	fx.reply(t)
	fx.reboot(t)
	fx.serve("D", "new.example\n")
	fx.update(t, manual())
	fx.want(t, dnsbl.FeedPrefix+"D", "ads.example")
}

// A Blacklist category is read from the database folder, so a reboot takes its source too.
func TestACategoryKeepsItsListAfterAReboot(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{
		map[string]any{"id": "UT1", "title": "UT1", "selected": true, "categories": "games"}}}
	fx.reply(t)
	mkdirs(t, filepath.Join(fx.db, "UT1"))
	touch(t, filepath.Join(fx.db, "UT1", "UT1_games"), "games.example\n")
	fx.update(t, manual())
	fx.want(t, dnsbl.FeedPrefix+"UT1_games", "games.example")
	fx.reboot(t)
	fx.update(t, manual())
	fx.want(t, dnsbl.FeedPrefix+"UT1_games", "games.example")
}

// An Update can be stopped while it fetches the IP feeds: the DNSBL lists it has published by then are kept already.
func TestTheDNSBLListsAreKeptBeforeTheIPFeedsRun(t *testing.T) {
	fx := newLostListsFixture(t)
	var kept error
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, kept = os.Stat(filepath.Join(fx.state, "lists", "dnsbl", "D.parsed.ndjson"))
		_, _ = w.Write([]byte("93.184.216.1\n"))
	}))
	t.Cleanup(server.Close)
	a := fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)["feeds"].([]any)[0].(map[string]any)
	a["url"] = server.URL + "/A"
	fx.reply(t)
	kept = errors.New("feed A was never fetched")
	fx.update(t, manual())
	if kept != nil {
		t.Errorf("D's copy while an IP feed is fetched: %v, want it written", kept)
	}
}

// WHEN a feed is disabled and another cannot be fetched after a reboot
// THEN the disabled one leaves the blocklists and its copy goes, while the failed one stays.
func TestADisabledFeedIsNotPutBack(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	for _, id := range []string{"feeds/ipv4", "feeds/dnsbl"} {
		fx.settings[id]["groups"].([]any)[0].(map[string]any)["feeds"].([]any)[0].(map[string]any)["state"] = "disabled"
	}
	fx.reply(t)
	fx.reboot(t)
	fx.down("A", "B", "D", "E")
	fx.update(t, manual())
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.217.1")
	if ids, err := fx.storeOf().IDs(dnsbl.FeedPrefix); err != nil || !slices.Equal(ids, []string{dnsbl.FeedPrefix + "E"}) {
		t.Errorf("DNSBL feeds published = %q, %v; want E alone", ids, err)
	}
	for _, list := range []string{"ip/A_v4.parsed.ip", "dnsbl/D.parsed.ndjson"} {
		if _, err := os.Stat(filepath.Join(fx.state, "lists", list)); !os.IsNotExist(err) {
			t.Errorf("the copy %s of a disabled feed: %v, want it gone", list, err)
		}
	}
}

// WHEN a feed put back after a reboot cannot be fetched
// THEN the closing report dates it by its list, and does not say that it has none yet.
func TestTheClosingReportDatesAFeedPutBack(t *testing.T) {
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	when := time.Unix(1_000_000_000, 0)
	for _, list := range []string{"original/A_v4.parsed.ip", "dnsbl/D.parsed.ndjson"} {
		if err := os.Chtimes(filepath.Join(fx.db, list), when, when); err != nil {
			t.Fatal(err)
		}
	}
	fx.update(t, manual())
	fx.reboot(t)
	fx.down("A", "D")
	fx.update(t, manual())
	log := logText(t, fx.log)
	log = log[strings.LastIndex(log, "[ IPv4/6 Last Updated"):]
	for _, name := range []string{"A_v4", "D"} {
		row := regexp.MustCompile(`(?m)^` + name + ` +.*$`).FindString(log)
		if !strings.Contains(row, when.Format(time.DateTime)+" (file time)") {
			t.Errorf("the report's row of %s = %q, want its list's time", name, row)
		}
	}
}
