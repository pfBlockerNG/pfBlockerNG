package crowdsec

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

const (
	minInterval          = 10 * time.Second
	minAppSecTimeout     = 50 * time.Millisecond
	maxAppSecTimeout     = 30 * time.Second
	defaultAppSecTimeout = 500 * time.Millisecond
	defaultTableV4       = "crowdsec_v4" // the generated rules name these (pfblockerng_crowdsec.inc)
	defaultTableV6       = "crowdsec_v6"
)

// Config is what Core runs the bouncer with, from its crowdsec settings (spec D3). The bouncer checks it itself: a field it refuses
// keeps the bouncer off, never half on.
type Config struct {
	APIURL              string
	APIKey              string
	LogLevel            string // debug, info, warning or error; "" is info
	SPOAListen          string // "" serves no SPOA
	AppSecURL           string
	AppSecTimeout       string // "" is 500ms
	AppSecFailureAction string // passthrough or deny; "" is passthrough

	// fixed by Core; the tests set them
	UpdateFrequency string
	TableV4         string
	TableV6         string

	interval      time.Duration
	appSecTimeout time.Duration
	level         logLevel
}

func (c *Config) validate() error {
	for field, def := range map[*string]string{&c.UpdateFrequency: "10s", &c.TableV4: defaultTableV4, &c.TableV6: defaultTableV6,
		&c.LogLevel: "info", &c.AppSecFailureAction: "passthrough"} {
		if *field == "" {
			*field = def
		}
	}
	u, err := url.Parse(c.APIURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(c.APIURL, " \t\r\n") {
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
	c.interval, err = time.ParseDuration(c.UpdateFrequency)
	if err != nil || c.interval < minInterval {
		return fmt.Errorf("update_frequency %q must be a duration of at least %s", c.UpdateFrequency, minInterval)
	}
	for _, t := range []struct{ key, name string }{{"table_v4", c.TableV4}, {"table_v6", c.TableV6}} {
		if !validTableName(t.name) {
			return fmt.Errorf("%s %q must be 1 to 31 of A-Z a-z 0-9 _ -, starting with a letter or _", t.key, t.name)
		}
	}
	if c.TableV4 == c.TableV6 {
		return errors.New("table_v4 and table_v6 must differ")
	}
	if c.level, err = parseLogLevel(c.LogLevel); err != nil {
		return err
	}
	if c.SPOAListen != "" {
		if _, _, err := spoa.ParseListen(c.SPOAListen); err != nil {
			return fmt.Errorf("spoa_listen: %w", err)
		}
	}
	if c.AppSecURL != "" {
		au, err := url.Parse(c.AppSecURL)
		if err != nil || (au.Scheme != "http" && au.Scheme != "https") || au.Host == "" || au.Hostname() == "" ||
			au.User != nil || au.RawQuery != "" || au.ForceQuery || au.Fragment != "" || strings.ContainsAny(c.AppSecURL, " \t\r\n") {
			return errors.New("appsec_url must be an http:// or https:// URL with a host, and no credentials, query or fragment")
		}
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

// validTableName: pf table names are at most 31 bytes; a leading letter or _ keeps pfctl from reading a flag.
func validTableName(s string) bool {
	if len(s) == 0 || len(s) > 31 {
		return false
	}
	for i, r := range s {
		letter := r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !letter && (i == 0 || !(r == '-' || (r >= '0' && r <= '9'))) {
			return false
		}
	}
	return true
}
