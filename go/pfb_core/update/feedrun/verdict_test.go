package feedrun

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

// Scenario: stage 6 owns the probe.
// Given a feed stage 6 has probed, when Run is given its verdict, then Run sends no request of its own: a changed verdict
// ingests the body the probe kept, an unchanged one follows the reuse rule, and a failed one fails the feed at the probe.
func TestRunTakesTheVerdictAndNeverProbes(t *testing.T) {
	var requests atomic.Int32
	var body atomic.Value
	body.Store("203.0.113.1\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer server.Close()
	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", server.URL+"/feed")
	dir := stage.Dirs["ipv4"]
	parsed, probe := filepath.Join(dir, "feed_v4.parsed.ip"), filepath.Join(dir, "feed_v4.probe")
	if got := runs(stage, feed, "none"); got.Outcome != "changed" || requests.Load() != 1 {
		t.Fatalf("the first run = %+v after %d requests, want changed after one transfer", got, requests.Load())
	}

	body.Store("203.0.113.2\n")
	if got := runs(stage, feed, "none"); got.Outcome != "changed" || !got.Answered || requests.Load() != 2 {
		t.Fatalf("a check that finds a change = %+v after %d requests, want its answer published without another request", got, requests.Load())
	}
	if regularExists(probe) || readFile(t, parsed) != "203.0.113.2\n" {
		t.Fatalf("a kept answer %v and the list %q, want none and the new list", regularExists(probe), readFile(t, parsed))
	}

	body.Store("203.0.113.3\n")
	if got := runs(stage, feed, "saved"); got.Outcome != "unchanged" || got.Answered || requests.Load() != 2 {
		t.Fatalf("a run that asks nothing = %+v after %d requests, want the list reused and no request", got, requests.Load())
	}
	if got := readFile(t, parsed); got != "203.0.113.2\n" {
		t.Fatalf("the list then = %q, want the last one kept", got)
	}
}

// The feed's source addresses (the settings' bindAddress and bindAddressV6) are the transfer's.
func TestBindAddressReachesTheRequest(t *testing.T) {
	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", "http://feed.example/list")
	feed.BindAddress = netip.MustParseAddr("192.0.2.10")
	feed.BindAddressV6 = netip.MustParseAddr("2001:db8::10")
	if request, reason := stage.Request(&feed); reason != "" || request.BindAddr != feed.BindAddress || request.BindAddrV6 != feed.BindAddressV6 {
		t.Fatalf("request = %+v (%q), want from %v and %v", request, reason, feed.BindAddress, feed.BindAddressV6)
	}
}

// Each parse failure is one record, as pfb_parse_fail_log() writes it, to the writer the caller passes.
func TestParseFailureRecordsGoToTheCallersWriter(t *testing.T) {
	stage := testStage(t)
	var records strings.Builder
	stage.ParseErrors = map[string]io.Writer{"ipv4": &records}
	feed := typedFeed("203.0.113.21\n1.2.3.4.5\n300.1.1.1\n")
	got := stage.Run(context.Background(), &feed, Job{})
	if got.Outcome != "changed" {
		t.Fatalf("run = %+v, want it changed", got)
	}
	lines := strings.Split(strings.TrimSuffix(records.String(), "\n"), "\n")
	want := []string{`Test_custom_v4,1\.2\.3\.4\.5,1\.2\.3\.4\.5,2`, `Test_custom_v4,300\.1\.1\.1,300\.1\.1\.1,3`}
	if len(lines) != len(want) {
		t.Fatalf("records = %q, want %d rows", records.String(), len(want))
	}
	for i, line := range lines {
		if !regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,` + want[i] + `$`).MatchString(line) {
			t.Errorf("record %d = %q, want <timestamp>,%s", i, line, want[i])
		}
	}
}
