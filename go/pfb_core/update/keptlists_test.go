package update

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
			t.Errorf("issues = %s, want one of %s", issues, resource)
		}
	}
}
