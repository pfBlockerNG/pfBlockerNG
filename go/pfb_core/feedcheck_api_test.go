package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// CheckFeedURL (issue #4510): the feed edit page asks Core whether a feed URL is one Core's download accepts, by the
// download's own gate and the settings' feed-host policy, so no PHP resolves a feed host. Literal addresses only: no DNS.

// startFeedCheck serves CheckFeedURL over a store whose ingest projection holds ingest, with local the one local folder.
func startFeedCheck(t *testing.T, ingest string) (h *harness, local string) {
	t.Helper()
	dir := t.TempDir()
	doc := `{"format":1,"revision":1,"projections":{"ingest":{"values":` + ingest + `}}}`
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := settings.Open(dir, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	local = t.TempDir()
	loop := &update.Loop{FeedLocalDirs: []string{local}, DBDir: t.TempDir(), GeoIPDir: t.TempDir()}
	return start(t, func(o *options) {
		for name, m := range feedCheckMethods(st, loop) {
			o.methods[name] = m
		}
	}, nil), local
}

type feedCheck struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

func checkFeed(t *testing.T, h *harness, url string, rsync bool) feedCheck {
	t.Helper()
	params, _ := json.Marshal(map[string]any{"url": url, "rsync": rsync})
	got := h.post("/v1/CheckFeedURL", string(params))
	if got.status != http.StatusOK {
		t.Fatalf("CheckFeedURL %s = %d %s, want 200", params, got.status, got.body)
	}
	var c feedCheck
	if err := json.Unmarshal(got.body, &c); err != nil {
		t.Fatalf("CheckFeedURL %s answered %s: %v", params, got.body, err)
	}
	return c
}

const feedCheckIngest = `{"feedHostAllowlist":[{"cidr":"10.1.0.0/16"}],"selfAddresses":[{"address":"192.168.1.1"}]}`

func TestCheckFeedURLAnswersTheDownloadGateOverTheSettingsPolicy(t *testing.T) {
	h, local := startFeedCheck(t, feedCheckIngest)
	inLocal := filepath.Join(local, "list.txt")
	if err := os.WriteFile(inLocal, []byte("192.0.2.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		url    string
		rsync  bool
		want   bool
		reason string // "" when any refusal reason does
	}{
		{url: "https://8.8.8.8/list.txt", want: true},
		{url: "http://10.2.0.5/list.txt", reason: "feed host resolves to a non-permitted address"},
		{url: "http://10.1.0.5/list.txt", want: true},    // allowlisted
		{url: "http://192.168.1.1/list.txt", want: true}, // the host itself, at the web root
		{url: "http://192.168.1.1/sub/list.txt"},         // the host itself, below the web root
		{url: "http://[fd00::1]/list.txt", reason: "feed host is a bracketed IPv6 literal"},
		{url: "http://2130706433/list.txt", reason: "feed host is a non-canonical IP literal"},
		{url: "gopher://8.8.8.8/list.txt"},
		{url: "file://" + inLocal, want: true},
		{url: "file:///etc/passwd"},
		{url: "8.8.8.8::module/list.txt", rsync: true, want: true},
		{url: "8.8.8.8::module/list.txt"}, // rsync is the feed's format, not its URL
		{url: "https://8.8.8.8/list.txt", rsync: true},
	} {
		got := checkFeed(t, h, c.url, c.rsync)
		if got.Allowed != c.want {
			t.Errorf("CheckFeedURL %q rsync=%t allowed = %t (%q), want %t", c.url, c.rsync, got.Allowed, got.Reason, c.want)
		}
		switch {
		case c.want && got.Reason != "":
			t.Errorf("CheckFeedURL %q allowed with a reason %q", c.url, got.Reason)
		case !c.want && got.Reason == "":
			t.Errorf("CheckFeedURL %q refused without a reason the page can show", c.url)
		case c.reason != "" && got.Reason != c.reason:
			t.Errorf("CheckFeedURL %q reason = %q, want %q", c.url, got.Reason, c.reason)
		}
	}
}

func TestCheckFeedURLLetsAnInternalHostThroughWhenTheFeedHostFilterIsOff(t *testing.T) {
	h, _ := startFeedCheck(t, `{"feedHostFilter":false}`)
	if got := checkFeed(t, h, "http://10.2.0.5/list.txt", false); !got.Allowed {
		t.Errorf("filter off: CheckFeedURL refused an internal host: %q", got.Reason)
	}
	if got := checkFeed(t, h, "http://[fd00::1]/list.txt", false); got.Allowed {
		t.Error("filter off: CheckFeedURL allowed a bracketed IPv6 literal, which the download refuses regardless")
	}
}

func TestCheckFeedURLRefusesParamsWithoutAURL(t *testing.T) {
	h, _ := startFeedCheck(t, feedCheckIngest)
	wantError(t, h.post("/v1/CheckFeedURL", `{}`), http.StatusBadRequest, codeInvalidArgument, "url")
	wantError(t, h.post("/v1/CheckFeedURL", `{"url":"https://8.8.8.8/x","other":1}`), http.StatusBadRequest, codeInvalidArgument, "other")
}

func TestCheckFeedURLAdmitsAFileInASelectedBlacklistProvidersFolder(t *testing.T) {
	dir, db := t.TempDir(), t.TempDir()
	doc := `{"format":1,"revision":1,"projections":{"schedule":{"values":{"categoryProviders":[{"id":"prov","selected":true}]}}}}`
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := settings.Open(dir, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(db, "prov", "prov_ads")
	if err := os.MkdirAll(filepath.Dir(list), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, []byte("example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := start(t, func(o *options) {
		for name, m := range feedCheckMethods(st, &update.Loop{DBDir: db, GeoIPDir: t.TempDir()}) {
			o.methods[name] = m
		}
	}, nil)
	if got := checkFeed(t, h, "file://"+list, false); !got.Allowed {
		t.Errorf("CheckFeedURL refused a list in the provider's folder: %q", got.Reason)
	}
}
