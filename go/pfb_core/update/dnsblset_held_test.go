package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// The DNSBL lists do not fit in RAM (issue #6032): the feeds that grew the most since the last build wait, and all else goes out.

// ramBox is a DNSBL build on a box with RAM for so many entries, over all layers.
type ramBox struct {
	DNSBLSet
	t      *testing.T
	room   int
	checks int
	groups []any
	top1m  bool
	client map[string]any // policy/clients
	log    bytes.Buffer
}

func newRAMBox(t *testing.T, room int, groups ...any) *ramBox {
	b := &ramBox{DNSBLSet: dnsblTree(t), t: t, room: room, groups: groups}
	b.Snapshot = filepath.Join(t.TempDir(), "dnsbl.snapshot")
	b.Log = &b.log
	b.ops = realOperations()
	b.ops.checkRAM = func(set dnsbl.Set, _, _ map[string]any, policies ...decider.Policies) error {
		b.checks++
		sets, entries := []dnsbl.Set{set}, len(set.Top1m)
		for _, l := range policies[0].Layers {
			sets = append(sets, l.Set)
		}
		for _, s := range sets {
			seen := map[string]bool{}
			for _, f := range s.Feeds {
				if !seen[f.Name] {
					seen[f.Name], entries = true, entries+len(f.Rows)
				}
			}
		}
		if entries > b.room {
			return fmt.Errorf("%d entries, room for %d: %w", entries, b.room, decider.ErrRAM)
		}
		return nil
	}
	return b
}

func names(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%04d.example", prefix, i)
	}
	return out
}

func (b *ramBox) build() DNSBLOut {
	b.t.Helper()
	b.log.Reset()
	b.checks = 0
	settings := snapshotSettings(b.groups)
	settings["policy/dnsbl"]["top1m"] = b.top1m
	if b.client != nil {
		settings["policy/clients"] = b.client
	}
	out, err := b.Build(context.Background(), DNSBLInput{Settings: settings})
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

// wantOut checks how many entries of each feed are published, and nothing of another feed.
func (b *ramBox) wantOut(want map[string]int) {
	b.t.Helper()
	got, err := b.Store.Entries(dnsbl.FeedPrefix)
	if err != nil {
		b.t.Fatal(err)
	}
	for name, n := range want {
		if have := got[dnsbl.FeedPrefix+name]; have != n {
			b.t.Errorf("%s has %d entries published, want %d", name, have, n)
		}
		delete(got, dnsbl.FeedPrefix+name)
	}
	if len(got) != 0 {
		b.t.Errorf("also published: %v", got)
	}
}

// wantServed checks which names the snapshot, the file that pfB-DNS serves, has and lacks: it holds them as text.
func (b *ramBox) wantServed(has, lacks []string) {
	b.t.Helper()
	file, err := os.ReadFile(b.Snapshot)
	if err != nil {
		b.t.Fatal(err)
	}
	for i, name := range append(slices.Clip(has), lacks...) {
		if want := i < len(has); bytes.Contains(file, []byte(name)) != want {
			b.t.Errorf("%s is in the snapshot: %t, want %t", name, !want, want)
		}
	}
}

// waiting are the feeds the build reports as waiting.
func waiting(out DNSBLOut) []string {
	var feeds []string
	for _, i := range out.Issues {
		if i.Code == "feed_waits_for_ram" {
			feeds = append(feeds, strings.TrimPrefix(i.Resource, "feed/dnsbl:"))
		}
	}
	return feeds
}

func snapshotFailed(out DNSBLOut) bool {
	return slices.ContainsFunc(out.Issues, func(i apply.Issue) bool { return i.Code == "dnsbl_snapshot_failed" })
}

func on(name string) map[string]any { return dnsblFeed(name, "enabled", "deny") }

// GIVEN two feeds in use
// WHEN one grows past the RAM of the box and the other gets a name, THEN the first keeps its last list, is named in an issue and in the log,
// and the other goes out;
// WHEN the box has the room, THEN the next build has the new list, though no feed changed, and nothing waits.
func TestTheFeedThatOutgrewTheRAMWaitsAndTheOthersGoOut(t *testing.T) {
	t.Parallel()
	b := newRAMBox(t, 100, dnsblGroup("G", "unbound", "", on("Big"), on("Other")))
	staged(t, b.DNSBLSet, "Big", names("big", 10)...)
	staged(t, b.DNSBLSet, "Other", names("other", 10)...)
	if out := b.build(); len(out.Issues) != 0 || b.checks != 1 {
		t.Fatalf("before-state: issues %+v after %d checks, want none after one", out.Issues, b.checks)
	}
	b.wantOut(map[string]int{"Big": 10, "Other": 10})

	staged(t, b.DNSBLSet, "Big", names("big", 500)...)
	staged(t, b.DNSBLSet, "Other", names("other", 11)...)
	for range 2 { // a second build finds the same
		out := b.build()
		if got := waiting(out); !slices.Equal(got, []string{"Big"}) || snapshotFailed(out) {
			t.Fatalf("waiting = %v, issues %+v; want Big alone", got, out.Issues)
		}
		b.wantOut(map[string]int{"Big": 10, "Other": 11})
		if !strings.Contains(b.log.String(), "Big: its new list does not fit in RAM") {
			t.Errorf("the log does not name the feed: %q", b.log.String())
		}
	}
	b.wantServed([]string{"big0009.example", "other0010.example"}, []string{"big0010.example"})

	b.room = 1000
	if out := b.build(); len(out.Issues) != 0 {
		t.Errorf("issues = %+v, want none once all fits", out.Issues)
	}
	b.wantOut(map[string]int{"Big": 500, "Other": 11})
	b.wantServed([]string{"big0499.example"}, nil)
}

// The feed that grew the most waits first, not the largest one, then the next until the rest fits; a feed that did not grow never waits.
func TestTheFeedsThatGrewTheMostWait(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		room       int
		wait       []string
		most, less int // entries published
	}{
		{1220, nil, 400, 300},
		{1219, []string{"Most"}, 10, 300},
		{540, []string{"Less", "Most"}, 10, 10},
	} {
		t.Run(fmt.Sprint(c.room), func(t *testing.T) {
			b := newRAMBox(t, 1000, dnsblGroup("G", "unbound", "", on("Large"), on("Shrank"), on("Most"), on("Less"), on("Little")))
			stage := func(lists map[string]int) {
				for name, n := range lists {
					staged(t, b.DNSBLSet, name, names(strings.ToLower(name), n)...)
				}
			}
			stage(map[string]int{"Large": 300, "Shrank": 200, "Most": 10, "Less": 10, "Little": 10})
			b.build()
			stage(map[string]int{"Large": 400, "Shrank": 100, "Most": 400, "Less": 300, "Little": 20})
			b.room = c.room
			if got := waiting(b.build()); !slices.Equal(got, c.wait) {
				t.Errorf("waiting = %v, want %v", got, c.wait)
			}
			b.wantOut(map[string]int{"Large": 400, "Shrank": 100, "Most": c.most, "Less": c.less, "Little": 20})
		})
	}
}

// A feed that was never published has no last list: it is left out, and its group stays in use, with no entry. A Custom Source never waits.
func TestANewFeedThatDoesNotFitIsLeftOutAndACustomSourceNeverWaits(t *testing.T) {
	t.Parallel()
	group := dnsblGroup("G", "unbound", "", on("Other"))
	b := newRAMBox(t, 100, group, dnsblGroup("Fresh", "unbound", "", on("New")))
	staged(t, b.DNSBLSet, "Other", names("other", 10)...)
	b.build()

	group["customList"] = "custom.example"
	staged(t, b.DNSBLSet, "G_custom", names("custom", 80)...)
	staged(t, b.DNSBLSet, "New", names("new", 30)...)
	out := b.build()
	if got := waiting(out); !slices.Equal(got, []string{"New"}) || snapshotFailed(out) {
		t.Fatalf("waiting = %v, issues %+v; want New alone", got, out.Issues)
	}
	b.wantOut(map[string]int{"Other": 10, "G_custom": 80, "New": 0})
	if !slices.ContainsFunc(out.DNSBL.Groups, func(g apply.Group) bool { return g.Name == "Fresh" && g.Entries == 0 }) {
		t.Errorf("groups = %+v, want Fresh among them: it would show as disabled", out.DNSBL.Groups)
	}
	if i := slices.IndexFunc(out.Issues, func(i apply.Issue) bool { return i.Code == "feed_waits_for_ram" }); !strings.Contains(out.Issues[i].Message, "left out") {
		t.Errorf("message = %q, want it to say that the feed is left out", out.Issues[i].Message)
	}
}

// When not even the last lists fit, the build is refused as a whole and the snapshot stays. The feeds keep the last lists that were in use, so
// that a later build still knows which one grew.
func TestLastListsThatDoNotFitRefuseTheBuildAndStayTheLast(t *testing.T) {
	t.Parallel()
	group := dnsblGroup("G", "unbound", "", on("Big"), on("Other"))
	b := newRAMBox(t, 100, group)
	staged(t, b.DNSBLSet, "Big", names("big", 10)...)
	staged(t, b.DNSBLSet, "Other", names("other", 10)...)
	b.build()
	before, _ := os.ReadFile(b.Snapshot)

	group["customList"] = "custom.example"
	staged(t, b.DNSBLSet, "G_custom", names("custom", 90)...)
	staged(t, b.DNSBLSet, "Big", names("big", 60)...)
	out := b.build()
	if !snapshotFailed(out) || len(waiting(out)) != 0 {
		t.Errorf("issues = %+v, want the refused build alone", out.Issues)
	}
	if after, _ := os.ReadFile(b.Snapshot); !bytes.Equal(after, before) {
		t.Error("a refused build changed the snapshot")
	}

	staged(t, b.DNSBLSet, "G_custom", names("custom", 70)...)
	out = b.build()
	if got := waiting(out); !slices.Equal(got, []string{"Big"}) || snapshotFailed(out) {
		t.Errorf("waiting = %v, issues %+v; want Big alone once the rest fits", got, out.Issues)
	}
	b.wantOut(map[string]int{"Big": 10, "Other": 10, "G_custom": 70})
}

// A feed that Baseline and a Group Policy use counts for both, and waits for both.
func TestAFeedWaitsForEveryLayer(t *testing.T) {
	t.Parallel()
	b := newRAMBox(t, 100, dnsblGroup("Games", "unbound", "", on("Shared")), dnsblGroup("Ads", "unbound", "", on("Other")))
	b.client = clientSettings(t, `{"id":"p.kids","name":"Kids","enabled":true,"userGroups":[{"group":"g"}],"dnsblGroups":[{"group":"Games"}]}`)["policy/clients"]
	staged(t, b.DNSBLSet, "Shared", names("shared", 10)...)
	staged(t, b.DNSBLSet, "Other", names("other", 10)...)
	if out := b.build(); len(out.Issues) != 0 {
		t.Fatalf("before-state: %+v", out.Issues)
	}
	staged(t, b.DNSBLSet, "Shared", names("shared", 46)...) // fits once with Other, not twice
	if got := waiting(b.build()); !slices.Equal(got, []string{"Shared"}) {
		t.Errorf("waiting = %v, want Shared", got)
	}
	b.wantOut(map[string]int{"Shared": 10, "Other": 10})
}

// What the publication leaves out does not count: repeats, also in the TOP1M list, and rows that the store cannot hold, which are still reported.
func TestRowsThatAreNotPublishedDoNotMakeAFeedWait(t *testing.T) {
	t.Parallel()
	b := newRAMBox(t, 60, dnsblGroup("G", "unbound", "", on("Ads")))
	b.top1m = true
	touch(t, b.Top1m, strings.Repeat(strings.Join(names("top", 10), "\n")+"\n", 3))
	staged(t, b.DNSBLSet, "Ads", append(slices.Repeat(names("ads", 50), 3), "a\tb.example")...)
	if out := b.build(); len(out.Issues) != 1 || out.Issues[0].Code != "rows_left_out" || !strings.HasPrefix(out.Issues[0].Message, "1 rows") {
		t.Errorf("issues = %+v, want the one row left out", out.Issues)
	}
	b.wantOut(map[string]int{"Ads": 50})
}

// Two feeds of one name share one list, which has the rows of both and waits as one.
func TestFeedsOfOneNameWaitTogether(t *testing.T) {
	t.Parallel()
	set := dnsbl.Set{Feeds: []dnsbl.Feed{{Name: "Ads", Group: "DNSBL_A", Rows: names("a", 30)}, {Name: "Other", Group: "DNSBL_A", Rows: names("o", 10)},
		{Name: "Ads", Group: "DNSBL_B", Rows: names("b", 30)}}}
	b := newRAMBox(t, 70)
	settings := snapshotSettings(nil)
	if waiting, refused := b.fitRAM(settings, &set, map[string]int{}); len(waiting) != 0 || refused != nil || len(set.Feeds) != 3 {
		t.Fatalf("room for all: waiting %v, refused %v, %d feeds", waiting, refused, len(set.Feeds))
	}
	b.room = 69
	if waiting, refused := b.fitRAM(settings, &set, map[string]int{}); len(waiting) != 1 || waiting[0].name != "Ads" || refused != nil ||
		len(set.Feeds[0].Rows) != 0 || len(set.Feeds[1].Rows) != 10 || len(set.Feeds[2].Rows) != 0 {
		t.Errorf("room for one less: waiting %v, refused %v, feeds %v; want Ads left out of both groups", waiting, refused, set.Feeds)
	}
}

// Many feeds that grew take few checks: each reads every list.
func TestManyGrownFeedsTakeFewChecks(t *testing.T) {
	t.Parallel()
	var feeds []map[string]any
	for i := range 60 {
		feeds = append(feeds, on(fmt.Sprintf("F%02d", i)))
	}
	b := newRAMBox(t, 100, dnsblGroup("G", "unbound", "", feeds...))
	for i := range 60 {
		staged(t, b.DNSBLSet, fmt.Sprintf("F%02d", i), names(fmt.Sprintf("f%02dn", i), 10)...)
	}
	if got := waiting(b.build()); len(got) != 50 || b.checks > 10 {
		t.Errorf("%d feeds wait after %d checks, want 50 after at most 10", len(got), b.checks)
	}
}

// An error of the check other than the RAM's holds no feed back: the snapshot's build reports it.
func TestACheckThatFailsHoldsNoFeedBack(t *testing.T) {
	t.Parallel()
	b := newRAMBox(t, 100, dnsblGroup("G", "unbound", "", on("Ads")))
	staged(t, b.DNSBLSet, "Ads", "ads.example")
	b.ops.checkRAM = func(dnsbl.Set, map[string]any, map[string]any, ...decider.Policies) error {
		return errors.New("no figure")
	}
	if out := b.build(); len(waiting(out)) != 0 {
		t.Errorf("issues = %+v", out.Issues)
	}
	b.wantOut(map[string]int{"Ads": 1})
}
