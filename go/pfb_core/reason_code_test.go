package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/scheduler"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Issue #6462: beside its English, Core gives a program that shows its own text a code for why it refuses what a person asked for
// (`reasonCode`), and the values of that text (`reasonParams`).

// because is an answer's code of its reason, and the values.
type because struct {
	ReasonCode   string         `json:"reasonCode"`
	ReasonParams map[string]any `json:"reasonParams"`
}

// refusal is the error of an answer: its class, its English and the code of its reason.
func refusal(t *testing.T, got reply) (code, message, reasonCode string) {
	t.Helper()
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			because
		} `json:"error"`
	}
	if err := json.Unmarshal(got.body, &env); err != nil {
		t.Fatalf("%s: %v", got.body, err)
	}
	return env.Error.Code, env.Error.Message, env.Error.ReasonCode
}

func TestCheckFeedURLGivesACodeForItsReason(t *testing.T) {
	h := startFeedCheck(t, feedCheckIngest)
	for _, c := range []struct {
		url    string
		rsync  bool
		code   string
		reason string
	}{
		{url: "gopher://8.8.8.8/list.txt", code: "feed_source_unsupported", reason: "not a feed source Core can download"},
		{url: "http://192.168.1.1/sub/list.txt", code: "feed_source_unsupported", reason: "not a feed source Core can download"},
		{url: "http://[fd00::1]/list.txt", code: "feed_host_bracketed", reason: "feed host is a bracketed IPv6 literal"},
		{url: "http://exa\u00admple..é/list.txt", code: "feed_host_invalid", reason: "feed host is not a valid IDN name"},
		{url: "http://exam%70le.com/list.txt", code: "feed_host_percent_encoded", reason: "feed host is percent-encoded"},
		{url: "http://2130706433/list.txt", code: "feed_host_ip_form", reason: "feed host is a non-canonical IP literal"},
		{url: "http://10.2.0.5/list.txt", code: "feed_host_internal", reason: "feed host resolves to a non-permitted address"},
		{url: "rsync://user@8.8.8.8/module/list.txt", rsync: true, code: "feed_rsync_url", reason: "feed rsync URL holds a login, ?, # or an IPv6 address"},
		{url: "ftp://8.8.8.8/list.txt;type=a", code: "feed_ftp_type", reason: "feed ftp URL has a type suffix"},
		{url: "ftp://8.8.8.8/li%0Dst.txt", code: "feed_ftp_path", reason: "feed ftp path contains a control character"},
		{url: "ftp://us%0Der@8.8.8.8/list.txt", code: "feed_ftp_login", reason: "feed ftp credentials contain a control character"},
		{url: "ftp://8.8.8.8/folder/", code: "feed_ftp_no_file", reason: "feed ftp URL names no file"},
	} {
		params, _ := json.Marshal(map[string]any{"url": c.url, "rsync": c.rsync})
		got := h.post("/v1/CheckFeedURL", string(params))
		wantJSON(t, got, http.StatusOK, `{"allowed":false,"reason":`+strconv.Quote(c.reason)+`,"reasonCode":"`+c.code+`"}`)
	}
	wantJSON(t, h.post("/v1/CheckFeedURL", `{"url":"https://8.8.8.8/list.txt"}`), http.StatusOK, `{"allowed":true}`)
}

// Each English reason that the download's gate has for a source is one that CheckFeedURL has a code for, but for those that it cannot give.
func TestEachReasonOfTheFeedURLGateHasACode(t *testing.T) {
	coded := map[string]bool{
		"feed host is empty":            true, // never given: a URL without a host is no source that Core can download
		"feed host could not be pinned": true, // never given: only a download pins the host
	}
	for _, kind := range feedRefusals {
		coded[kind.With().Message] = true
	}
	gate := `"(feed (?:host|ftp|rsync) [^"]*)"`
	for name, reasons := range map[string]string{
		"feedfetch/vet.go": gate, "feedfetch/ftp.go": gate, "feedfetch/rsync_unix.go": gate,
		"../internal/localfeed/localfeed.go": `"%s is (not a regular file [^"]*)"`,
	} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		found := regexp.MustCompile(reasons).FindAllStringSubmatch(string(src), -1)
		if len(found) == 0 {
			t.Errorf("%s has no reason that this test knows, so it reads the wrong words", name)
		}
		for _, m := range found {
			if !coded[m[1]] {
				t.Errorf("%s: CheckFeedURL has no code for %q", name, m[1])
			}
		}
	}
}

func TestAnUpdateThatIsRefusedSaysWhyWithACode(t *testing.T) {
	c, f, _ := startUnlockCore(t)
	wantJSON(t, c.post("StartUpdate", `{"requestId":"s1","trigger":"manual"}`), http.StatusOK, `{}`)
	c.waitLog("", "update program started")
	if code, message, reason := refusal(t, c.post("StartUpdate", `{"requestId":"s2","trigger":"manual"}`)); code != codeConflict ||
		message != "an Update is running" || reason != "update_running" {
		t.Errorf("a second Update: %s, %q, reasonCode %q; want conflict, \"an Update is running\", update_running", code, message, reason)
	}
	body := `{"requestId":"u1","unlocks":[{"domain":"a.example","type":"DNSBL","expires":` + soon + `}]}`
	if code, message, reason := refusal(t, c.post("SetTemporaryUnlocks", body)); code != codeConflict ||
		message != "an Update is running; ask again after it" || reason != "update_running" {
		t.Errorf("an unlock while it runs: %s, %q, reasonCode %q; want update_running and the message as it was", code, message, reason)
	}
	f.release()
	c.waitFinished("manual")
}

func TestAnUnlockWithoutADNSBLBuildSaysSoWithACode(t *testing.T) {
	holdQuarters(t)
	dir := scratchDir(t)
	storeDir := t.TempDir()
	c := startCore(t, dir, "--update-cmd", newFakeUpdate(t).path, "--resource-dir", storeDir)
	body := `{"requestId":"u1","unlocks":[{"domain":"a.example","type":"DNSBL","expires":` + soon + `}]}`
	if code, message, reason := refusal(t, c.post("SetTemporaryUnlocks", body)); code != codeConflict || reason != "no_dnsbl_build" ||
		message != "Core holds no DNSBL build to unlock a domain in; run an Update first" {
		t.Errorf("%s, %q, reasonCode %q; want conflict, no_dnsbl_build and the message as it was", code, message, reason)
	}
}

// Core refuses an Update and an unlock for long work of its own too (issue #6328): the code is not that of an Update that runs.
func TestARefusalForCoresOwnWorkHasACodeOfItsOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		store := resources.Open(t.TempDir())
		gate := update.New(filepath.Join(dir, "update.log"), nil, nil)
		sched := scheduler.New(scheduler.Config{StatePath: filepath.Join(dir, "state.json"), Logf: t.Logf})
		sched.Bind(func(req update.Request, commit func() (map[string]int64, error)) error {
			return gate.Start(req, commit)
		})
		held, end := make(chan struct{}), make(chan struct{})
		go func() { _ = gate.Hold(func() error { close(held); <-end; return nil }) }()
		<-held
		_, start := updateMethods(dir, sched, gate)["StartUpdate"].call(t.Context(), []byte(`{"requestId":"s1","trigger":"manual"}`))
		_, unlock := unlockMethods(store, newLedger(store, gate, nil, t.Logf))["SetTemporaryUnlocks"].call(t.Context(), []byte(`{"requestId":"u1","unlocks":[]}`))
		close(end)
		synctest.Wait()
		for method, err := range map[string]error{"StartUpdate": start, "SetTemporaryUnlocks": unlock} {
			body, _ := json.Marshal(err)
			var got struct {
				Code    string `json:"code"`
				Message string `json:"message"`
				because
			}
			if json.Unmarshal(body, &got) != nil || got.Code != codeConflict || got.ReasonCode != "core_busy" ||
				!strings.HasPrefix(got.Message, "Core is still finishing a change of its own") {
				t.Errorf("%s: %s; want conflict, core_busy and a message that names no Update", method, body)
			}
		}
	})
}

func TestARowThatCannotBeCheckedSaysWhyWithACode(t *testing.T) {
	h := startDNSCoreOff(t, scratchDir(t), nil, map[string]any{"mode": "standalone", "servers": "custom", "customServers": "dot 192.0.2.9"})
	for row, want := range map[string]string{
		`{"transport":"tls","host":"dns.example","address":""}`: `{"field":"row.transport","message":"must be normal, auto, doq, doh, dot or odoh","code":"server_transport"}`,
		`{"transport":"normal","host":"","address":""}`:         `{"field":"row.address","message":"must be one IPv4 or IPv6 address","code":"server_address"}`,
		`{"transport":"dot","host":"9.9.9.9","address":""}`: `{"field":"row.host","message":"must be a DNS hostname, with Encrypted (Auto) or (DoH) optionally with :port",` +
			`"code":"server_host"}`,
	} {
		wantJSON(t, h.post("CheckUpstreamServers", `{"row":`+row+`}`), http.StatusBadRequest,
			`{"error":{"code":"invalid_argument","message":"the row cannot be checked","fieldErrors":[`+want+`]}}`)
	}
}
