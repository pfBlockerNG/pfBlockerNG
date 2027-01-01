package crowdsec

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func validConfigMap() map[string]any {
	return map[string]any{
		"api_url":   "https://lapi.example.test:8080/",
		"api_key":   testKey,
		"log_level": "info",
	}
}

func configJSON(t *testing.T, m map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseConfigReadsTheD3File(t *testing.T) {
	cfg, err := parseConfig(configJSON(t, validConfigMap()))
	if err != nil {
		t.Fatalf("parseConfig(valid) = %v", err)
	}
	if cfg.APIURL != "https://lapi.example.test:8080/" || cfg.APIKey != testKey {
		t.Fatalf("parsed config = %+v; want the file's values", cfg)
	}
	if cfg.level != slog.LevelInfo {
		t.Fatalf("level = %d; want info", cfg.level)
	}
}

func TestParseConfigDefaultsTheOptionalValues(t *testing.T) {
	m := validConfigMap()
	for _, key := range []string{"log_level"} {
		delete(m, key)
	}
	cfg, err := parseConfig(configJSON(t, m))
	if err != nil {
		t.Fatalf("parseConfig(minimal) = %v", err)
	}
	if cfg.level != slog.LevelInfo || cfg.AppSecFailureAction != "passthrough" || cfg.appSecTimeout != defaultAppSecTimeout {
		t.Fatalf("defaults = %+v (level %d); want the D3 values", cfg, cfg.level)
	}
}

// #6839: an address that is never reached does not keep the bouncer off, which would empty its tables. Only where it is typed is it refused.
func TestParseConfigTakesAnAddressThatIsNeverReached(t *testing.T) {
	for _, key := range []string{"api_url", "appsec_url"} {
		m := validConfigMap()
		m[key] = "http://192.0.2.1:80800/"
		if _, err := parseConfig(configJSON(t, m)); err != nil {
			t.Errorf("%s: %v", key, err)
		}
	}
}

// Every rejected value is an error, and no error message repeats the key.
func TestParseConfigRejectsHostileValues(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		value any
	}{
		{"url ftp scheme", "api_url", "ftp://lapi.example.test/"},
		{"url no host", "api_url", "http://"},
		{"url relative", "api_url", "lapi.example.test:8080"},
		{"url userinfo", "api_url", "https://user:pw@lapi.example.test/"},
		{"url query", "api_url", "https://lapi.example.test/?x=1"},
		{"url fragment", "api_url", "https://lapi.example.test/#x"},
		{"url space", "api_url", "https://lapi example.test/"},
		{"url leading space", "api_url", " https://lapi.example.test/"},
		{"url javascript", "api_url", "javascript:alert(1)"},
		{"url empty", "api_url", ""},
		{"key empty", "api_key", ""},
		{"key too long", "api_key", strings.Repeat("k", 257)},
		{"key space", "api_key", "abc def"},
		{"key tab", "api_key", "abc\tdef"},
		{"key newline", "api_key", "abc\ndef"},
		{"key non-ascii", "api_key", "abcdé"},
		{"key control", "api_key", "abc\x7fdef"},
		{"key number", "api_key", 12345},
		{"log level unknown", "log_level", "verbose"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := validConfigMap()
			m[tc.key] = tc.value
			cfg, err := parseConfig(configJSON(t, m))
			if err == nil {
				t.Fatalf("parseConfig accepted %s = %#v (config %+v)", tc.key, tc.value, cfg)
			}
			if s, isString := tc.value.(string); isString && tc.key == "api_key" && s != "" &&
				strings.Contains(err.Error(), s) {
				t.Fatalf("error %q repeats the key", err)
			}
			if strings.Contains(err.Error(), testKey) {
				t.Fatalf("error %q contains the configured key", err)
			}
		})
	}
}
