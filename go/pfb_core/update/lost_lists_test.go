package update

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// lostListsFixture is a loop fixture whose feeds come over HTTP: the IPv4 feeds A and B (group Abuse) and the DNSBL feeds D
// and E (group Ads), D with an address for DNSBLIP. A path that bodies does not hold answers 503.
type lostListsFixture struct {
	*loopFixture
	mu     sync.Mutex
	bodies map[string]string
	asked  map[string]int // the requests for each path
	url    string
}

func newLostListsFixture(t *testing.T) *lostListsFixture {
	t.Helper()
	fx := &lostListsFixture{loopFixture: newLoopFixture(t), asked: map[string]int{}, bodies: map[string]string{
		"A": "93.184.216.1\n", "B": "93.184.217.1\n", "D": "ads.example\n151.101.1.7\n", "E": "more.example\n"}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.mu.Lock()
		text, ok := fx.bodies[strings.TrimPrefix(r.URL.Path, "/")]
		fx.asked[strings.TrimPrefix(r.URL.Path, "/")]++
		fx.mu.Unlock()
		if !ok {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(text))
	}))
	t.Cleanup(server.Close)
	fx.url = server.URL
	fx.settings["ingest"]["feedHostFilter"] = false // the server is on the loopback address
	fx.configure(t, []string{"A", "B"}, []string{"D", "E"})
	return fx
}

// configure answers the settings read with the named feeds, every one enabled.
func (fx *lostListsFixture) configure(t *testing.T, ip, names []string) {
	t.Helper()
	feeds := func(headers []string) (out []any) {
		for _, h := range headers {
			out = append(out, map[string]any{"header": h, "state": "enabled", "format": "auto", "url": fx.url + "/" + h})
		}
		return out
	}
	fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)["feeds"] = feeds(ip)
	fx.settings["feeds/dnsbl"]["groups"].([]any)[0].(map[string]any)["feeds"] = feeds(names)
	fx.reply(t)
}

// serve sets what the feed server answers for name; down has it answer 503.
func (fx *lostListsFixture) serve(name, text string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.bodies[name] = text
}

func (fx *lostListsFixture) requestsFor(name string) int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.asked[name]
}

func (fx *lostListsFixture) down(names ...string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	for _, n := range names {
		delete(fx.bodies, n)
	}
}

// reboot takes what a reboot takes on a box whose /var is a RAM disk: the database folder and the resource store in it.
// Core's state folder stays.
func (fx *lostListsFixture) reboot(t *testing.T) {
	t.Helper()
	for _, dir := range []string{fx.db, fx.store} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	mkdirs(t, fx.db)
}

func (fx *lostListsFixture) update(t *testing.T, req Request) {
	t.Helper()
	if _, err := fx.run(t, req); err != nil {
		t.Fatalf("run = %v, want success\n%s", err, logText(t, fx.log))
	}
}

func (fx *lostListsFixture) snapshotFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fx.state, "dnsbl.snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (fx *lostListsFixture) want(t *testing.T, id string, want ...string) {
	t.Helper()
	if got := storeMembers(t, fx.storeOf(), id); !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", id, got, want)
	}
}

// Scenario: issue #5002, a feed whose download fails after a RAM-disk reboot keeps its last good list.
//
// GIVEN DNSBL and IPv4 feeds an Update fetched and published, and a reboot that took the database folder and the store
// WHEN an Update runs while the server of one feed of each kind is down
// THEN the snapshot pfB-DNS serves, the DNSBL data, DNSBLIP and the IPv4 set are what they were, and the feeds are reported
// failed;
// WHEN the server is back and the retry runs
// THEN the feeds are fetched again and their new lists replace the kept ones.
func TestAFeedThatCannotBeFetchedAfterARAMDiskRebootKeepsItsLastList(t *testing.T) {
	t.Parallel()
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	before := fx.snapshotFile(t)
	fx.want(t, dnsbl.FeedPrefix+"D", "ads.example")
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	fx.want(t, "ip-set/DNSBLIP/ipv4", "151.101.1.7")

	fx.reboot(t)
	fx.down("A", "D")
	fx.update(t, manual())
	if fx.snapshotFile(t) != before {
		t.Error("the Update replaced the good snapshot, though nothing it lists changed")
	}
	for id, want := range map[string][]string{dnsbl.FeedPrefix + "D": {"ads.example"}, dnsbl.FeedPrefix + "E": {"more.example"},
		"ip-set/Abuse/ipv4": {"93.184.216.1", "93.184.217.1"}, "ip-set/DNSBLIP/ipv4": {"151.101.1.7"}} {
		if ids, err := fx.storeOf().IDs(id); err != nil || !slices.Contains(ids, id) {
			t.Errorf("%s is not published (%v)", id, err)
			continue
		}
		fx.want(t, id, want...)
	}
	issues, _ := json.Marshal(fx.request(t)["issues"])
	for _, resource := range []string{`"resource":"feed/dnsbl:D","stage":"download"`, `"resource":"ip-set/Abuse/ipv4","stage":"download"`} {
		if !strings.Contains(string(issues), resource) {
			t.Errorf("issues = %s, want the failed feed's %s", issues, resource)
		}
	}

	fx.serve("A", "93.184.216.2\n")
	fx.serve("D", "new.example\n")
	fx.update(t, Request{Trigger: "retry", Scope: "both", Force: "none"})
	fx.want(t, dnsbl.FeedPrefix+"D", "new.example")
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.2", "93.184.217.1")
}

// Scenario: issue #5002, a feed taken out of the settings leaves the blocklists, also when the Update has a failed feed.
//
// GIVEN feeds an Update published, and a reboot that took the database folder and the store
// WHEN a feed of each kind is removed and the other feed of its group cannot be fetched
// THEN the removed feeds are gone and the failed ones stay;
// WHEN the removed feeds are configured again while their server is down
// THEN nothing of their old lists comes back.
func TestARemovedFeedLeavesTheBlocklistsThoughAnotherFeedFails(t *testing.T) {
	t.Parallel()
	fx := newLostListsFixture(t)
	fx.update(t, manual())
	fx.reboot(t)
	fx.down("A", "B", "D", "E")
	fx.configure(t, []string{"B"}, []string{"E"})
	fx.update(t, manual())
	fx.want(t, dnsbl.FeedPrefix+"E", "more.example")
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.217.1")
	if ids, err := fx.storeOf().IDs(dnsbl.FeedPrefix); err != nil || !slices.Equal(ids, []string{dnsbl.FeedPrefix + "E"}) {
		t.Errorf("DNSBL feeds published = %q, %v; want E alone", ids, err)
	}

	fx.configure(t, []string{"A", "B"}, []string{"D", "E"})
	fx.update(t, manual())
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.217.1")
	if ids, err := fx.storeOf().IDs(dnsbl.FeedPrefix); err != nil || !slices.Equal(ids, []string{dnsbl.FeedPrefix + "E"}) {
		t.Errorf("DNSBL feeds published = %q, %v; want E alone: D was removed, so its old list is not served again", ids, err)
	}
}

// WHEN a feed has never been fetched and its download fails THEN the other feeds are built and published.
func TestAFeedNeverFetchedDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()
	fx := newLostListsFixture(t)
	fx.down("A", "D")
	fx.update(t, manual())
	fx.want(t, dnsbl.FeedPrefix+"E", "more.example")
	fx.want(t, "ip-set/Abuse/ipv4", "93.184.217.1")
	if len(fx.snapshotFile(t)) == 0 {
		t.Error("the snapshot is empty")
	}
}
