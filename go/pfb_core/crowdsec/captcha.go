package crowdsec

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// The captcha flow of CrowdSec's HAProxy SPOA bouncer (#4767): the page, the provider's answer posted to the same URL and verified here,
// then a signed cookie and a redirect.
const (
	captchaCookie        = "pfb_captcha"
	captchaPassedTTL     = 24 * time.Hour
	captchaVerifyTimeout = 3 * time.Second
	captchaKeySize       = 32
)

// captchaProviders: the widget script, the widget's class (its answer is the form field <class>-response) and the verification URL.
var captchaProviders = map[string]struct{ js, key, verify string }{
	"turnstile": {"https://challenges.cloudflare.com/turnstile/v0/api.js", "cf-turnstile", "https://challenges.cloudflare.com/turnstile/v0/siteverify"},
	"hcaptcha":  {"https://hcaptcha.com/1/api.js", "h-captcha", "https://api.hcaptcha.com/siteverify"},
	"recaptcha": {"https://www.google.com/recaptcha/api.js", "g-recaptcha", "https://www.google.com/recaptcha/api/siteverify"},
}

type captcha struct {
	js, key, verifyURL string
	siteKey, secret    string
	signKey            []byte
	client             *http.Client
	now                func() time.Time
}

// captchaSiteKeyPattern is a site key as the providers issue it, which the captcha page holds in an attribute as it is.
var captchaSiteKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// newCaptcha is the Config's captcha; nil (a captcha is answered ban) without a known provider, a site key, a secret or a signing key.
func newCaptcha(cfg *Config) (*captcha, error) {
	p, ok := captchaProviders[cfg.CaptchaProvider]
	if !ok || !captchaSiteKeyPattern.MatchString(cfg.CaptchaSiteKey) || cfg.CaptchaSecret == "" || cfg.CaptchaKeyFile == "" {
		return nil, nil
	}
	key, err := captchaSigningKey(cfg.CaptchaKeyFile)
	if err != nil {
		return nil, err
	}
	return &captcha{js: p.js, key: p.key, verifyURL: p.verify, siteKey: cfg.CaptchaSiteKey, secret: cfg.CaptchaSecret, signKey: key,
		client: &http.Client{Timeout: captchaVerifyTimeout}, now: time.Now}, nil
}

// captchaSigningKey reads the node's cookie signing key, made once (mode 0600) when the file is missing or too short.
func captchaSigningKey(path string) ([]byte, error) {
	if key, err := os.ReadFile(path); err == nil && len(key) >= captchaKeySize {
		return key, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, captchaKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".captcha-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil { // CreateTemp made it 0600
		return nil, err
	}
	return key, nil
}

// captchaToken is a solved captcha: only a client that solved one holds a cookie.
type captchaToken struct {
	Exp int64 `json:"exp"`
}

func (c *captcha) mac(payload string) string {
	m := hmac.New(sha256.New, c.signKey)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (c *captcha) sign(t captchaToken) string {
	raw, _ := json.Marshal(t)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + c.mac(payload)
}

// parse is the cookie's token; false when it is not signed with this node's key or has expired.
func (c *captcha) parse(value string) (captchaToken, bool) {
	payload, mac, ok := strings.Cut(value, ".")
	if !ok || !hmac.Equal([]byte(mac), []byte(c.mac(payload))) {
		return captchaToken{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	var t captchaToken
	if err != nil || json.Unmarshal(raw, &t) != nil || c.now().Unix() >= t.Exp {
		return captchaToken{}, false
	}
	return t, true
}

func (c *captcha) setCookie(r httpRequest, value string, maxAge time.Duration) spoa.Action {
	ck := http.Cookie{Name: captchaCookie, Value: value, Path: "/", MaxAge: int(maxAge / time.Second), HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.tls}
	if maxAge <= 0 {
		ck.MaxAge = -1 // Max-Age=0
	}
	return spoa.SetTxnVar("captcha_cookie", spoa.StringValue(ck.String()))
}

// answer runs the flow for a client under a captcha: allow with a valid passed cookie or a verified answer, else the captcha.
func (c *captcha) answer(ctx context.Context, ip netip.Addr, r httpRequest) (actions []spoa.Action, remediation string, solved bool) {
	if _, ok := c.parse(r.cookie()); ok {
		return nil, "allow", false
	}
	if answer := r.formValue(c.key + "-response"); answer != "" && c.verify(ctx, ip, answer) {
		tok := captchaToken{Exp: c.now().Add(captchaPassedTTL).Unix()}
		return []spoa.Action{c.setCookie(r, c.sign(tok), captchaPassedTTL), spoa.SetTxnVar("redirect", spoa.StringValue(sitePath(r.url)))}, "allow", true
	}
	return []spoa.Action{
		spoa.SetTxnVar("captcha_site_key", spoa.StringValue(c.siteKey)),
		spoa.SetTxnVar("captcha_frontend_js", spoa.StringValue(c.js)),
		spoa.SetTxnVar("captcha_frontend_key", spoa.StringValue(c.key)),
	}, "captcha", false
}

// clear deletes the cookie of a client that no captcha covers.
func (c *captcha) clear(r httpRequest) []spoa.Action {
	if r.cookie() == "" {
		return nil
	}
	return []spoa.Action{c.setCookie(r, "", 0)}
}

// verify asks the provider whether the answer is right; any failure is a wrong answer.
func (c *captcha) verify(ctx context.Context, ip netip.Addr, answer string) bool {
	form := url.Values{"secret": {c.secret}, "response": {answer}, "remoteip": {ip.String()}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var out struct {
		Success bool `json:"success"`
	}
	return resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) == nil && out.Success
}

// httpRequest is what the bouncer reads of the request HAProxy sends: method, url, version, headers (req.hdrs), body, ssl.
type httpRequest struct {
	method, url, version string
	header               http.Header
	body                 []byte
	tls                  bool
}

func parseHTTPRequest(msg spoa.Message) httpRequest {
	var r httpRequest
	str := func(name string) string {
		v, _ := msg.Arg(name)
		s, _ := v.AsString()
		return s
	}
	r.method, r.url, r.version = str("method"), str("url"), str("version")
	if raw := str("headers"); raw != "" {
		h, _ := textproto.NewReader(bufio.NewReader(strings.NewReader(raw + "\r\n"))).ReadMIMEHeader()
		r.header = http.Header(h)
	}
	if v, ok := msg.Arg("body"); ok {
		if v.Type == spoa.DataTypeBinary {
			r.body = v.Bytes
		} else if s, ok := v.AsString(); ok {
			r.body = []byte(s)
		}
	}
	if v, ok := msg.Arg("ssl"); ok {
		r.tls = v.Bool
	}
	return r
}

func (r httpRequest) cookie() string {
	ck, err := (&http.Request{Header: r.header}).Cookie(captchaCookie)
	if err != nil {
		return ""
	}
	return ck.Value
}

// formValue is a field of a POSTed urlencoded form.
func (r httpRequest) formValue(name string) string {
	if r.method != http.MethodPost || !strings.HasPrefix(strings.ToLower(r.header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		return ""
	}
	form, err := url.ParseQuery(string(bytes.TrimSpace(r.body)))
	if err != nil {
		return ""
	}
	return form.Get(name)
}

// sitePath is the path and query of HAProxy's url, or / when it would lead to another host.
func sitePath(raw string) string {
	p := requestURI(raw)
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		return "/"
	}
	return p
}

// pageAnswer says the request is the captcha page's own form, answered, from a client without a valid cookie: the captcha flow can
// only redirect it or show the captcha again, never let it through.
func (c *captcha) pageAnswer(r httpRequest) bool {
	_, passed := c.parse(r.cookie())
	return !passed && r.formValue("pfb_captcha_page") == "1" && r.formValue(c.key+"-response") != ""
}
