package update

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// feedsOfAGroup is the settings of one group that holds feeds, by header and URL.
func feedsOfAGroup(feeds [][2]string) map[string]any {
	var items []any
	for _, f := range feeds {
		credentials := ""
		if u, err := url.Parse(f[1]); err == nil && u.User != nil { // the settings hold them apart
			credentials, u.User = u.User.String(), nil
			f[1] = u.String()
		}
		items = append(items, map[string]any{"header": f[0], "state": "disabled", "format": "auto", "url": f[1], "credentials": credentials})
	}
	return map[string]any{"groups": []any{map[string]any{"name": "Ads", "action": "unbound", "updateFrequency": "Never", "feeds": items}}}
}

// redactor is what an Update over changed settings makes of the text of a line of its output.
func redactor(t *testing.T, changed map[string]map[string]any) func(text string) string {
	t.Helper()
	fx := newLoopFixture(t)
	for id, values := range changed {
		fx.settings[id] = values
	}
	fx.reply(t)
	st, err := settings.Load(&settings.AdapterBackend{Path: fx.adapter}, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	service := output.NewService(&out)
	service.Hide(secrets(st))
	line := service.Entries("update", false)
	return func(text string) string {
		out.Reset()
		if _, err := line.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(strings.TrimPrefix(out.String(), "update: "), "\n")
	}
}

// What a line keeps and loses of a URL: a list service puts its key in the query, in a folder or in a file's name. With its host, a
// path is hidden whatever it is; alone, it and a query's value are hidden where they can be a key.
func TestTheLinesShowNoKeyOfAFeedsURL(t *testing.T) {
	redact := redactor(t, map[string]map[string]any{"feeds/dnsbl": feedsOfAGroup([][2]string{
		{"ET", "https://h.example/1234567890123456/reputation/list.txt.gz?key=to%2Fken99"},
		{"Short", "https://s.example/hosts"},
		{"Letters", "https://q.example/get?key=abcdefghijklmnop&word=malware_domains&type=domain"},
		{"dshield_7d", "https://d.example/dshield_7d?list=dshield_7d"},
		{"Local", "file:///var/db/secret99"},
	}), "schedule": {"categoryProviders": []any{
		map[string]any{"id": "one", "title": "One", "feed": "ftp://someuser:pass%20word@h.example/a/b", "username": "", "password": ""},
		map[string]any{"id": "two", "title": "Two", "feed": "ftp://tokenuser@h.example/a/b", "username": "", "password": ""},
		map[string]any{"id": "three", "title": "Three", "feed": "https://h.example/a/b", "username": "onlyuser", "password": ""}}}})
	for _, tc := range []struct{ text, want string }{
		{"https://h.example/1234567890123456/reputation/list.txt.gz?[redacted]", "https://h.example[redacted]?[redacted]"},
		{"no /1234567890123456/reputation/list.txt.gz", "no [redacted]"},
		{"key 1234567890123456, to/ken99 or to%2Fken99", "key [redacted], [redacted] or [redacted]"},
		{"key=to%2Fken99", "[redacted]"},
		{"reputation list.txt.gz", "reputation list.txt.gz"},
		{"https://s.example/hosts", "https://s.example[redacted]"},
		{"/var/db/hosts/hosts.txt", "/var/db/hosts/hosts.txt"},
		{"abcdefghijklmnop malware_domains domain", "[redacted] malware_domains domain"},
		{"key=abcdefghijklmnop&word=malware_domains&type=domain", "[redacted]"},
		{"dshield_7d", "dshield_7d"},
		{"/var/db/secret99", "/var/db/secret99"},
		{"someuser, pass word, pass%20word, Basic c29tZXVzZXI6cGFzcyB3b3Jk", "[redacted], [redacted], [redacted], Basic [redacted]"},
		{"tokenuser, Basic dG9rZW51c2VyOg==", "[redacted], Basic [redacted]"},
		{"onlyuser, Basic b25seXVzZXI6", "[redacted], Basic [redacted]"},
	} {
		if got := redact(tc.text); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.text, got, tc.want)
		}
	}
}

// With every feed of the Feeds page in the settings, Core's own words, folders and files and the names of the feeds stay readable.
func TestTheFeedsOfTheCatalogHideNoWordOfCore(t *testing.T) {
	raw, err := os.ReadFile("../../../src/usr/local/www/pfblockerng/pfblockerng_feeds.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog any
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	var feeds [][2]string
	seen := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, item := range v {
				walk(item)
			}
		case map[string]any:
			if header := str(v, "header"); header != "" && str(v, "url") != "" && !seen[header] {
				seen[header] = true
				feeds = append(feeds, [2]string{header, str(v, "url")})
			}
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(catalog)
	if len(feeds) < 200 {
		t.Fatalf("%d feeds in the catalog, want its hundreds", len(feeds))
	}
	redact := redactor(t, map[string]map[string]any{"feeds/dnsbl": feedsOfAGroup(feeds)})
	lines := []string{"Downloading update .. 200 OK. hosts domains format adblock malware phishing blocklist plaintext nohtml malware_domains",
		"dnsbl_parse_error TIME,D,domain,<0>not_a domain,2", "Executing post-script: ip_post_exit.sh exited non-zero [ 3 ]"}
	for _, f := range feeds {
		lines = append(lines, "feed ipv4:"+f[0]+"_v4")
		for _, file := range []string{"original/*_v4.orig", "deny/*_v4.txt", "permit/*_v4.txt", "match/*_v4.txt", "native/*_v4.txt", "dnsbl/*.txt"} {
			lines = append(lines, filepath.Join("/var/db/pfblockerng/core", strings.Replace(file, "*", f[0], 1)))
		}
	}
	for _, line := range lines {
		if got := redact(line); got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
}
