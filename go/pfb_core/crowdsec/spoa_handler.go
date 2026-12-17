package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

const (
	maxAppSecBodyRead  = 16 << 10
	maxAppSecReqBody   = 64 << 10
	appSecErrLogWindow = 30 * time.Second
)

// spoaVar prefixes CrowdSec's variables: Core's one SPOE agent sets them under its own prefix, txn.pfb.crowdsec.* (#4303).
const spoaVar = "crowdsec."

// spoaState holds the atomically swapped decision radix tree, optional AppSec client, and SPOA metrics.
type spoaState struct {
	trees   atomic.Pointer[spoaTrees]
	appSec  *appSecClient
	captcha *captcha // nil: a captcha is answered ban

	lookups       atomic.Uint64
	blocked       atomic.Uint64
	appsecLookups atomic.Uint64
	appsecBlocked atomic.Uint64
	appsecErrors  atomic.Uint64
	captchaServed atomic.Uint64
	captchaSolved atomic.Uint64
}

func newSPOAState(cfg *Config, log *slog.Logger) *spoaState {
	st := &spoaState{}
	st.swap(nil, nil)
	if cfg != nil && cfg.AppSecURL != "" {
		st.appSec = newAppSecClient(cfg.AppSecURL, cfg.APIKey, cfg.appSecTimeout, cfg.AppSecFailureAction, log)
	}
	if cfg != nil {
		var err error
		if st.captcha, err = newCaptcha(cfg); err != nil && log != nil {
			log.Warn("captcha off, a captcha is answered ban: the signing key: {err}", "err", err)
		}
	}
	return st
}

// spoaTrees are the active bans and captchas, swapped together.
type spoaTrees struct{ bans, captchas *spoa.RadixTree[spoaDecision] }

// swap replaces the active decision trees (nil: empty) atomically without disrupting live SPOA connections.
func (s *spoaState) swap(bans, captchas *spoa.RadixTree[spoaDecision]) {
	empty := spoa.NewRadixBuilder[spoaDecision]().Build()
	if bans == nil {
		bans = empty
	}
	if captchas == nil {
		captchas = empty
	}
	s.trees.Store(&spoaTrees{bans, captchas})
}

func (s *spoaState) counts() (v4, v6 int) {
	t := s.trees.Load()
	b4, b6 := t.bans.Counts()
	c4, c6 := t.captchas.Counts()
	return b4 + c4, b6 + c6
}

// lookup finds the client's decision: a ban first, then a captcha.
func (s *spoaState) lookup(ip netip.Addr) (spoaDecision, bool) {
	t := s.trees.Load()
	if dec, ok := t.bans.Lookup(ip); ok {
		return dec, true
	}
	return t.captchas.Lookup(ip)
}

// check answers one SPOA request for the client ip (invalid: the request named none) from the cached LAPI decisions, then, when
// the lists did not ban (listsBan) and none matched, from AppSec. It sets the request's one remediation (#4767): ban when the lists
// or CrowdSec banned, the captcha flow for a captcha (ban without a provider), else allow.
func (s *spoaState) check(ctx context.Context, ip netip.Addr, msg spoa.Message, listsBan bool) ([]spoa.Action, bool) {
	actions, blocked := s.decide(ctx, ip, msg, !listsBan)
	s.lookups.Add(1)
	if blocked {
		s.blocked.Add(1)
	}
	captchaDecision := actionMap(actions)[spoaVar+"remediation"].String == "captcha"
	remediation := "allow"
	switch {
	case listsBan || (blocked && !(captchaDecision && s.captcha != nil)):
		remediation = "ban"
	case captchaDecision:
		more, rem, solved := s.captcha.answer(ctx, ip, parseHTTPRequest(msg))
		actions, remediation = append(actions, more...), rem
		if rem == "captcha" {
			s.captchaServed.Add(1)
		}
		if solved {
			s.captchaSolved.Add(1)
		}
	case s.captcha != nil:
		actions = append(actions, s.captcha.clear(parseHTTPRequest(msg))...)
	}
	return append(actions, spoa.SetTxnVar("remediation", spoa.StringValue(remediation))), blocked
}

func actionMap(actions []spoa.Action) map[string]spoa.Value {
	out := make(map[string]spoa.Value, len(actions))
	for _, a := range actions {
		out[a.Name] = a.Value
	}
	return out
}

func (s *spoaState) decide(ctx context.Context, ip netip.Addr, msg spoa.Message, appSec bool) ([]spoa.Action, bool) {
	bypass := []spoa.Action{spoa.SetTxnVar(spoaVar+"remediation", spoa.StringValue("bypass"))}
	if !ip.IsValid() {
		return bypass, false
	}

	if dec, ok := s.lookup(ip); ok {
		actions := []spoa.Action{
			spoa.SetTxnVar(spoaVar+"remediation", spoa.StringValue(dec.Remediation)),
			spoa.SetTxnVar(spoaVar+"origin", spoa.StringValue(dec.Origin)),
			spoa.SetTxnVar(spoaVar+"scenario", spoa.StringValue(dec.Scenario)),
		}
		return actions, dec.Remediation != "" && dec.Remediation != "bypass"
	}

	if appSec && s.appSec != nil && hasAppSecArgs(msg) {
		s.appsecLookups.Add(1)
		dec, blocked, err := s.appSec.evaluate(ctx, ip, parseHTTPRequest(msg))
		if err != nil {
			s.appsecErrors.Add(1)
		}
		if blocked {
			s.appsecBlocked.Add(1)
		}
		actions := []spoa.Action{
			spoa.SetTxnVar(spoaVar+"remediation", spoa.StringValue(dec.Remediation)),
		}
		if dec.Origin != "" {
			actions = append(actions, spoa.SetTxnVar(spoaVar+"origin", spoa.StringValue(dec.Origin)))
		}
		if dec.Scenario != "" {
			actions = append(actions, spoa.SetTxnVar(spoaVar+"scenario", spoa.StringValue(dec.Scenario)))
		}
		return actions, blocked
	}

	return bypass, false
}

func hasAppSecArgs(m spoa.Message) bool {
	for _, k := range []string{"method", "url", "headers"} {
		if _, ok := m.Arg(k); ok {
			return true
		}
	}
	return false
}

// appSecClient forwards non-blocked HTTP metadata to CrowdSec's Security Engine AppSec endpoint.
type appSecClient struct {
	endpoint      string
	apiKey        string
	timeout       time.Duration
	failureAction string // "passthrough" or "deny"
	client        *http.Client
	log           *slog.Logger
	lastErrLog    atomic.Int64
}

func newAppSecClient(endpoint, apiKey string, timeout time.Duration, failureAction string, log *slog.Logger) *appSecClient {
	if timeout <= 0 {
		timeout = defaultAppSecTimeout
	}
	if failureAction != "deny" {
		failureAction = "passthrough"
	}
	return &appSecClient{
		endpoint:      endpoint,
		apiKey:        apiKey,
		timeout:       timeout,
		failureAction: failureAction,
		client: &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 64,
				IdleConnTimeout:     60 * time.Second,
			},
		},
		log: log,
	}
}

type appSecResponse struct {
	Action     string `json:"action"`
	HTTPStatus int    `json:"http_status"`
	Scenario   string `json:"scenario"`
}

func (c *appSecClient) evaluate(ctx context.Context, ip netip.Addr, r httpRequest) (spoaDecision, bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var bodyReader io.Reader = http.NoBody
	httpMethod := http.MethodGet
	if raw := r.body; len(raw) > 0 {
		if len(raw) > maxAppSecReqBody {
			raw = raw[:maxAppSecReqBody]
		}
		bodyReader = bytes.NewReader(raw)
		httpMethod = http.MethodPost
	}

	req, err := http.NewRequestWithContext(reqCtx, httpMethod, c.endpoint, bodyReader)
	if err != nil {
		return c.onFailure(err)
	}
	// As CrowdSec's own HAProxy bouncer sends it: the client's headers, then AppSec's own over them (#4767)
	if r.header != nil {
		req.Header = r.header.Clone()
	}
	req.Header.Set("X-Crowdsec-Appsec-Api-Key", c.apiKey)
	req.Header.Set("X-Crowdsec-Appsec-Ip", ip.String())
	req.Header.Set("X-Crowdsec-Appsec-Host", sanitizeHeaderValue(r.header.Get("Host")))
	req.Header.Set("X-Crowdsec-Appsec-Uri", sanitizeHeaderValue(requestURI(r.url)))
	req.Header.Set("X-Crowdsec-Appsec-Verb", sanitizeHeaderValue(r.method))
	req.Header.Set("X-Crowdsec-Appsec-Http-Version", appSecHTTPVersion(r.version))
	req.Header.Set("X-Crowdsec-Appsec-User-Agent", sanitizeHeaderValue(r.header.Get("User-Agent")))

	resp, err := c.client.Do(req)
	if err != nil {
		return c.onFailure(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxAppSecBodyRead))

	if resp.StatusCode == http.StatusOK {
		return spoaDecision{Remediation: "bypass"}, false, nil
	}
	if resp.StatusCode >= 500 {
		return c.onFailure(&httpStatusError{code: resp.StatusCode})
	}
	var parsed appSecResponse
	_ = json.Unmarshal(body, &parsed)
	action := strings.ToLower(strings.TrimSpace(parsed.Action))
	if action == "" || action == "allow" {
		if resp.StatusCode == http.StatusForbidden {
			action = "ban"
		} else {
			return spoaDecision{Remediation: "bypass"}, false, nil
		}
	}
	if action == "bypass" {
		return spoaDecision{Remediation: "bypass"}, false, nil
	}
	return spoaDecision{
		Remediation: action,
		Origin:      "appsec",
		Scenario:    parsed.Scenario,
	}, true, nil
}

type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string { return "appsec returned HTTP " + http.StatusText(e.code) }

func (c *appSecClient) onFailure(err error) (spoaDecision, bool, error) {
	now := time.Now().UnixNano()
	prev := c.lastErrLog.Load()
	if c.log != nil && (prev == 0 || now-prev >= int64(appSecErrLogWindow)) && c.lastErrLog.CompareAndSwap(prev, now) {
		logFiltered(c.log, c.apiKey, slog.LevelWarn, "appsec evaluation failed ({action}): {err}", "err", err, "action", c.failureAction)
	}
	if c.failureAction == "deny" {
		return spoaDecision{Remediation: "ban", Origin: "appsec-error"}, true, err
	}
	return spoaDecision{Remediation: "bypass"}, false, err
}

// requestURI is the path and query of HAProxy's url, which HTTP/2 gives as the whole URL.
func requestURI(raw string) string {
	if strings.HasPrefix(raw, "/") {
		return raw
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.RequestURI()
	}
	return raw
}

// appSecHTTPVersion is HAProxy's req.ver ("1.1", "2.0") as AppSec reads it ("11", "20"); none is HTTP/1.1.
func appSecHTTPVersion(raw string) string {
	v := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "HTTP/")
	switch v {
	case "":
		return "11"
	case "1", "2", "3":
		return v + "0"
	}
	return strings.ReplaceAll(v, ".", "")
}

func sanitizeHeaderValue(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}
