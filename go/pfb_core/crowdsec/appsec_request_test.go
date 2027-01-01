package crowdsec

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// #4767: AppSec gets the request as CrowdSec's own HAProxy bouncer sends it: the client's headers, the body (POST) or none (GET),
// and its own headers, with the HTTP version as AppSec reads it ("11", "20") and the URI as a path even when HTTP/2 names the
// whole URL.
func TestAppSecGetsTheRequestLikeCrowdSecsBouncerSendsIt(t *testing.T) {
	type seen struct {
		method string
		header http.Header
		body   string
	}
	got := make(chan seen, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- seen{r.Method, r.Header.Clone(), string(body)}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	st := newSPOAState(&Config{APIKey: "appsec-key", SPOA: true, AppSecURL: ts.URL, appSecTimeout: time.Second, AppSecFailureAction: "passthrough"}, nil)

	ask := func(version, url, body string) seen {
		t.Helper()
		args := []spoa.KV{
			{Key: "method", Value: spoa.StringValue("POST")},
			{Key: "url", Value: spoa.StringValue(url)},
			{Key: "version", Value: spoa.StringValue(version)},
			{Key: "headers", Value: spoa.BinaryValue([]byte("Host: shop.example\r\nUser-Agent: curl/8.0\r\nX-Probe: 1\r\nCookie: a=b\r\n\r\n"))},
		}
		if body != "" {
			args = append(args, spoa.KV{Key: "body", Value: spoa.BinaryValue([]byte(body))})
		}
		st.check(context.Background(), netip.MustParseAddr("203.0.113.5"), spoa.Message{Name: "pfb-check", Args: args}, false, false)
		select {
		case s := <-got:
			return s
		default:
			t.Fatalf("AppSec not asked for %s %s", version, url)
			return seen{}
		}
	}

	s := ask("1.1", "/login?id=1", "user=admin'--")
	if s.method != http.MethodPost || s.body != "user=admin'--" {
		t.Fatalf("with a body: %s %q; want POST with the body", s.method, s.body)
	}
	for name, want := range map[string]string{
		"X-Crowdsec-Appsec-Ip": "203.0.113.5", "X-Crowdsec-Appsec-Uri": "/login?id=1", "X-Crowdsec-Appsec-Host": "shop.example",
		"X-Crowdsec-Appsec-Verb": "POST", "X-Crowdsec-Appsec-User-Agent": "curl/8.0", "X-Crowdsec-Appsec-Http-Version": "11",
		"X-Crowdsec-Appsec-Api-Key": "appsec-key", "X-Probe": "1", "Cookie": "a=b",
	} {
		if s.header.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, s.header.Get(name), want)
		}
	}

	s = ask("2.0", "https://shop.example/cart?item=2", "")
	if s.method != http.MethodGet || s.header.Get("X-Crowdsec-Appsec-Uri") != "/cart?item=2" || s.header.Get("X-Crowdsec-Appsec-Http-Version") != "20" {
		t.Fatalf("HTTP/2 without a body: %s uri %q version %q; want GET /cart?item=2 20", s.method, s.header.Get("X-Crowdsec-Appsec-Uri"),
			s.header.Get("X-Crowdsec-Appsec-Http-Version"))
	}
}
