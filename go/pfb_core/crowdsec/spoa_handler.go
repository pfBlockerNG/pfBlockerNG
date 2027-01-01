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
	"strconv"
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
	if cfg != nil {
		if cfg.AppSecURL != "" {
			st.appSec = newAppSecClient(cfg.AppSecURL, cfg.APIKey, cfg.appSecTimeout, cfg.AppSecFailureAction, log)
		}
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

// check answers one SPOA request for the client ip (invalid: the request named none) like CrowdSec's bouncer (#4767): the cached
// LAPI decisions, else AppSec, give CrowdSec's remediation; a captcha runs the captcha flow (ban without a provider), and a client
// through its captcha still goes to AppSec. It sets the request's one remediation (ban whenever the lists banned, listsBan) and
// reports whether CrowdSec kept the client out. permitted: a Permit group that goes before CrowdSec has ip, so the decisions do not count; AppSec,
// which judges the request and not the address, still does (#6786).
func (s *spoaState) check(ctx context.Context, ip netip.Addr, msg spoa.Message, listsBan, permitted bool) ([]spoa.Action, bool) {
	s.lookups.Add(1)
	actions, rem := decisionVars(spoaDecision{Remediation: "bypass"}), "bypass"
	if !permitted {
		actions, rem = s.fromDecisions(ip)
	}
	if listsBan {
		blocked := rem != "bypass"
		if blocked {
			s.blocked.Add(1)
		}
		return append(actions, spoa.SetTxnVar("remediation", spoa.StringValue("ban"))), blocked
	}
	appSec := ip.IsValid() && s.appSec != nil && hasAppSecArgs(msg)
	r := parseHTTPRequest(msg)
	decided := rem != "bypass"
	appSecRem := "bypass"
	switch {
	case !decided && appSec && s.captcha != nil && s.captcha.pageAnswer(r):
		// the answer to AppSec's captcha goes to the provider: verified, it is redirected; else the captcha is shown again
		actions, rem = decisionVars(spoaDecision{Remediation: "captcha", Origin: "appsec"}), "captcha"
	case !decided && appSec:
		actions, appSecRem = s.fromAppSec(ctx, ip, r)
		rem = appSecRem
	}
	more, remediation, solved := s.remediate(ctx, ip, r, rem)
	if remediation == "allow" && decided && rem == "captcha" && !solved && appSec { // the answered captcha is redirected: it reaches no application
		var appActs []spoa.Action
		if appActs, appSecRem = s.fromAppSec(ctx, ip, r); appSecRem != "bypass" {
			var after []spoa.Action
			after, remediation, _ = s.remediate(ctx, ip, r, appSecRem)
			actions, more = appActs, append(more, after...)
		}
	}
	blocked := remediation != "allow"
	if blocked {
		s.blocked.Add(1)
		if appSecRem != "bypass" {
			s.appsecBlocked.Add(1)
		}
	}
	return append(append(actions, more...), spoa.SetTxnVar("remediation", spoa.StringValue(remediation))), blocked
}

// remediate turns CrowdSec's remediation into the request's: allow for none (clearing a captcha cookie), the captcha flow for a
// captcha while a provider is set (solved: this request answered it), else ban.
func (s *spoaState) remediate(ctx context.Context, ip netip.Addr, r httpRequest, rem string) (actions []spoa.Action, remediation string, solved bool) {
	switch {
	case rem == "bypass":
		if s.captcha != nil {
			return s.captcha.clear(r), "allow", false
		}
		return nil, "allow", false
	case rem == "captcha" && s.captcha != nil:
		actions, remediation, solved = s.captcha.answer(ctx, ip, r)
		if remediation == "captcha" {
			s.captchaServed.Add(1)
		}
		if solved {
			s.captchaSolved.Add(1)
		}
		return actions, remediation, solved
	}
	return nil, "ban", false
}

// fromDecisions is the cached LAPI decision for ip as CrowdSec's variables, and its remediation ("bypass" for none).
func (s *spoaState) fromDecisions(ip netip.Addr) ([]spoa.Action, string) {
	dec, ok := spoaDecision{}, false
	if ip.IsValid() {
		dec, ok = s.lookup(ip)
	}
	if !ok || dec.Remediation == "" {
		dec = spoaDecision{Remediation: "bypass"}
	}
	return decisionVars(dec), dec.Remediation
}

// fromAppSec is AppSec's answer for the request as CrowdSec's variables, and its remediation ("bypass" for none).
func (s *spoaState) fromAppSec(ctx context.Context, ip netip.Addr, r httpRequest) ([]spoa.Action, string) {
	s.appsecLookups.Add(1)
	dec, err := s.appSec.evaluate(ctx, ip, r)
	if err != nil {
		s.appsecErrors.Add(1)
	}
	return decisionVars(dec), dec.Remediation
}

func decisionVars(dec spoaDecision) []spoa.Action {
	actions := []spoa.Action{spoa.SetTxnVar(spoaVar+"remediation", spoa.StringValue(dec.Remediation))}
	if dec.Origin != "" {
		actions = append(actions, spoa.SetTxnVar(spoaVar+"origin", spoa.StringValue(dec.Origin)))
	}
	if dec.Scenario != "" {
		actions = append(actions, spoa.SetTxnVar(spoaVar+"scenario", spoa.StringValue(dec.Scenario)))
	}
	return actions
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
			// a redirect is an answer without a verdict: following it would send the key on and take the target's 200 as allow (#4814)
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log: log,
	}
}

type appSecResponse struct {
	Action     string `json:"action"`
	HTTPStatus int    `json:"http_status"`
	Scenario   string `json:"scenario"`
}

func (c *appSecClient) evaluate(ctx context.Context, ip netip.Addr, r httpRequest) (spoaDecision, error) {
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
		return spoaDecision{Remediation: "bypass"}, nil
	}
	if resp.StatusCode < 400 || resp.StatusCode >= 500 { // whatever the body says: only 200, 403 or a 4xx naming an action is an answer
		return c.onFailure(&httpStatusError{code: resp.StatusCode})
	}
	var parsed appSecResponse
	_ = json.Unmarshal(body, &parsed)
	action := strings.ToLower(strings.TrimSpace(parsed.Action))
	if action == "" && resp.StatusCode != http.StatusForbidden {
		// no verdict (a 401 is a wrong or revoked key): a failure, as CrowdSec's own bouncer reads it (#4791)
		return c.onFailure(&httpStatusError{code: resp.StatusCode})
	}
	if action == "" || action == "allow" {
		if resp.StatusCode == http.StatusForbidden {
			action = "ban"
		} else {
			return spoaDecision{Remediation: "bypass"}, nil
		}
	}
	if action == "bypass" {
		return spoaDecision{Remediation: "bypass"}, nil
	}
	return spoaDecision{
		Remediation: action,
		Origin:      "appsec",
		Scenario:    parsed.Scenario,
	}, nil
}

type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string {
	return strings.TrimSpace("appsec returned HTTP " + strconv.Itoa(e.code) + " " + http.StatusText(e.code))
}

func (c *appSecClient) onFailure(err error) (spoaDecision, error) {
	now := time.Now().UnixNano()
	prev := c.lastErrLog.Load()
	if c.log != nil && (prev == 0 || now-prev >= int64(appSecErrLogWindow)) && c.lastErrLog.CompareAndSwap(prev, now) {
		logFiltered(c.log, c.apiKey, slog.LevelWarn, "appsec evaluation failed ({action}): {err}", "err", err, "action", c.failureAction)
	}
	if c.failureAction == "deny" {
		return spoaDecision{Remediation: "ban", Origin: "appsec-error"}, err
	}
	return spoaDecision{Remediation: "bypass"}, err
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
	if raw == "" {
		return "11"
	}
	return strings.ReplaceAll(raw, ".", "")
}

func sanitizeHeaderValue(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}
