package crowdsec

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	interval             = 10 * time.Second // D3: a pull every 10 s
	minAppSecTimeout     = 50 * time.Millisecond
	maxAppSecTimeout     = 30 * time.Second
	defaultAppSecTimeout = 500 * time.Millisecond
	tableV4              = "crowdsec_v4" // the generated rules name these (pfblockerng_crowdsec.inc)
	tableV6              = "crowdsec_v6"
)

// Config is what Core runs the bouncer with, from its crowdsec settings (spec D3). The bouncer checks it itself: a field it refuses
// keeps the bouncer off, never half on.
type Config struct {
	APIURL              string
	APIKey              string
	LogLevel            string // debug, info, warning or error; "" is info
	SPOA                bool   // answers Core's SPOA listener with the decisions (and AppSec)
	AppSecURL           string
	AppSecTimeout       string // "" is 500ms
	AppSecFailureAction string // passthrough or deny; "" is passthrough
	CaptchaProvider     string // turnstile, hcaptcha or recaptcha; "" (or a key missing): a captcha is answered ban
	CaptchaSiteKey      string
	CaptchaSecret       string
	CaptchaKeyFile      string // the node's cookie signing key, made once

	appSecTimeout time.Duration
	level         slog.Level
}

func (c *Config) validate() error {
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.AppSecFailureAction == "" {
		c.AppSecFailureAction = "passthrough"
	}
	if !HTTPURL(c.APIURL) {
		return errors.New("api_url must be an http:// or https:// URL with a host, and no credentials, query or fragment")
	}
	if n := len(c.APIKey); n == 0 || n > 256 {
		return errors.New("api_key must be 1 to 256 characters")
	}
	for i := 0; i < len(c.APIKey); i++ {
		if c.APIKey[i] <= ' ' || c.APIKey[i] >= 0x7f {
			return errors.New("api_key must be printable ASCII without whitespace")
		}
	}
	var err error
	if c.level, err = parseLogLevel(c.LogLevel); err != nil {
		return err
	}
	if c.AppSecURL != "" && !HTTPURL(c.AppSecURL) {
		return errors.New("appsec_url must be an http:// or https:// URL with a host, and no credentials, query or fragment")
	}
	if c.AppSecTimeout == "" {
		c.appSecTimeout = defaultAppSecTimeout
	} else {
		c.appSecTimeout, err = time.ParseDuration(c.AppSecTimeout)
		if err != nil || c.appSecTimeout < minAppSecTimeout || c.appSecTimeout > maxAppSecTimeout {
			return fmt.Errorf("appsec_timeout %q must be a duration between %s and %s", c.AppSecTimeout, minAppSecTimeout, maxAppSecTimeout)
		}
	}
	if c.AppSecFailureAction != "passthrough" && c.AppSecFailureAction != "deny" {
		return fmt.Errorf("appsec_failure_action %q must be passthrough or deny", c.AppSecFailureAction)
	}
	return nil
}

// ReachableURL is whether the bouncer takes s as its LAPI's address and a connection can be made to it. It is for the place where s is typed: the bouncer
// itself starts with any HTTPURL, because off it would empty its tables (issue #6839).
func ReachableURL(s string) bool {
	if !HTTPURL(s) {
		return false
	}
	u, _ := url.Parse(s)
	port, err := strconv.ParseUint(cmp.Or(u.Port(), "80"), 10, 16)
	return err == nil && port != 0 && !strings.ContainsFunc(u.Hostname(), func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// HTTPURL is whether the bouncer takes s as its LAPI's address or AppSec's: an http:// or https:// URL with a host, and no credentials, query, fragment or whitespace.
func HTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Hostname() != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.ContainsAny(s, " \t\r\n")
}
