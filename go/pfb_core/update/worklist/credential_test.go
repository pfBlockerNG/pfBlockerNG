package worklist

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

func credentialSets(value string) map[string]any {
	return map[string]any{"sets": []any{map[string]any{"id": "s", "values": []any{map[string]any{"name": "key", "value": value}}}}}
}

// withSet is f's only row naming the credential set s, whose field key the URL's query and a header carry.
func (f *fixture) withSet(in Input, value string) Input {
	f.row()["url"], f.row()["credential"] = f.row()["url"].(string)+"?k={key}", "s"
	f.row()["headers"] = []any{map[string]any{"name": "Key", "value": "{key}"}}
	in = f.input(in)
	in.Settings["credentials"] = credentialSets(value)
	return in
}

// A feed whose set has the value is transferred with it; its Source, which logs and errors name, stays the template.
func TestAFeedWithACredentialSetSendsItsValues(t *testing.T) {
	f := newFixture(t, "https://feed.example/list")
	in := f.withSet(named(), "se cret")
	f.row()["state"] = "flex"
	item := onlyItem(t, build(t, in))
	request, reason := f.stage.Request(item.Feed)
	if reason != "" || request.URL != "https://feed.example/list?k=se+cret" || !reflect.DeepEqual(request.Headers, []string{"Key: se cret"}) {
		t.Fatalf("request = %+v, reason %q; want the value in the query and the header", request, reason)
	}
	if item.Feed.Source != "https://feed.example/list?k={key}" {
		t.Errorf("Source = %q, want the template", item.Feed.Source)
	}
	if request.Flex {
		t.Error("a feed with a credential set retries without a certificate check")
	}
}

// Without the value the feed is stopped: no request leaves, its list and its fail marker stay, and it is not kept
// pending, as only a settings change can build it.
func TestAFeedWhoseCredentialIsMissingIsStoppedWithoutARequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	for name, in := range map[string]Input{
		"a scheduled check": named(),
		"a forced download": {Trigger: "manual", Scope: "both", Force: "download"},
		"an earlier change": {Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}, PendingFeeds: []string{"ipv4:A_v4"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, srv.URL+"/list")
			f.stage.Fetcher.Policy.NoFilter = true
			in = f.withSet(in, "")
			writeFile(t, f.path(".fail"), "")
			plan := build(t, in)
			item := onlyItem(t, plan)
			if item.Stopped != "credential_missing" || !slices.Equal(item.Feed.Missing, []string{"key"}) || item.Feed.Credential != "s" {
				t.Fatalf("item = %+v, want stopped as credential_missing naming the set s and the field key", item)
			}
			if hits.Load() != 0 {
				t.Errorf("%d requests left without the credential", hits.Load())
			}
			if !present(f.path(".fail")) || !feedstage.ListsPublished(f.dir, item.Feed) {
				t.Error("the feed's fail marker or its list is gone")
			}
			if len(plan.PendingFeeds) != 0 {
				t.Errorf("pending = %v, want none", plan.PendingFeeds)
			}
		})
	}
}

// The record of a kept probe body names the template and the set, never a value: a new key keeps it, another set does not.
func TestProbeSourceOfACredentialSetHoldsNoValue(t *testing.T) {
	record := func(set, value string) string {
		f := newFixture(t, "https://feed.example/list")
		f.withSet(named(), value)
		f.row()["credential"] = set
		sets := credentialSets(value)
		sets["sets"].([]any)[0].(map[string]any)["id"] = set
		source, ok := probeIdentity(candidate{feed: feedFor("ipv4", f.group, f.row(), sets), stage: f.stage, dir: f.dir})
		if !ok {
			t.Fatal("no source for a remote feed")
		}
		return source
	}
	if a, b := record("s", "one"), record("s", "two"); a != b {
		t.Errorf("the record depends on the value: %q and %q", a, b)
	}
	if a, b := record("s", "one"), record("other", "one"); a == b {
		t.Error("the record is the same for two credential sets")
	}
}
