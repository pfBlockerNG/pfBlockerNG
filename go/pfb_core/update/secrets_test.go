package update

import (
	"encoding/json"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
// path is hidden whatever it is; alone, it and a query's value are hidden where they can be a key. The login and the headers of a feed
// are hidden as they are stored and as they are sent, but for a header that takes nothing of a credential set.
func TestTheLinesShowNoKeyOfAFeedsURL(t *testing.T) {
	redact := redactor(t, map[string]map[string]any{"feeds/dnsbl": feedsOfAGroup([][2]string{
		{"ET", "https://h.example/1234567890123456/reputation/list.txt.gz?key=to%2Fken99"},
		{"Short", "https://s.example/hosts"},
		{"Letters", "https://q.example/get?key=abcdefghijklmnop&word=malware_domains&type=domain"},
		{"dshield_7d", "https://d.example/dshield_7d?list=dshield_7d"},
		{"Local", "file:///var/db/secret99"},
		{"Bare", "https://b.example/list?barequeryabc"},
		{"File", "https://f.example/x/blocklist2024.txt"},
		{"Root", "https://root.example/"},
		{"Named", "https://n.example/get?Api_Key=abcdefghij&kind=klmnopqrst"},
		{"Spaced", " https://space.example/folder/list?barespaced"},
		{"Module", "r.example::mod/folder/list"},
		{"Escape", "rsync://e.example/mod/%zz/list?bareescape"},
	}), "feeds/ipv4": {"groups": []any{map[string]any{"name": "Own", "action": "Deny_Inbound", "updateFrequency": "Never", "feeds": []any{
		map[string]any{"header": "Stored", "state": "disabled", "format": "auto", "url": "https://c.example/", "credentials": "LOWuser%2fa:LOW%2fsecret"},
		map[string]any{"header": "setfeed_7d", "state": "disabled", "format": "auto", "url": "https://t.example/setfeed_7d/{short}", "credential": "my_set",
			"headers": []any{map[string]any{"name": "X-Key", "value": " key-{short} "}, map[string]any{"name": "X-Kind", "value": "plainlist"}}}}}}},
		"credentials": {"sets": []any{map[string]any{"id": "my_set", "values": []any{map[string]any{"name": "short", "value": "ab1"},
			map[string]any{"name": "padded", "value": " padded pass "}, map[string]any{"name": "unseen", "value": "zero\u200bwidth"}}}}}, "extras": {"maxmindAccount": "123456", "maxmindKey": "MMkey07"}, "schedule": {"categoryProviders": []any{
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
		{"rawq=barequeryabc", "rawq=[redacted]"},
		{"https://f.example/x/blocklist2024.txt is no blocklist2024.txt", "https://f.example[redacted] is no blocklist2024.txt"},
		{"https://root.example/", "https://root.example/"},
		{"LOWuser%2fa:LOW%2fsecret", "[redacted]"},
		{"LOWuser%2fa, LOW%2fsecret", "[redacted], [redacted]"},
		{"feed setfeed_7d: https://t.example/setfeed_7d/ab1", "feed setfeed_7d: https://t.example[redacted]"},
		{"X-Key is key-ab1, X-Kind is plainlist", "X-Key is [redacted], X-Kind is plainlist"},
		{"abcdefghij of kind klmnopqrst", "[redacted] of kind klmnopqrst"},
		{"detected= https://space.example/folder/list, barespaced", "detected= https://space.example[redacted], [redacted]"},
		{"detected=r.example::mod/folder/list", "detected=r.example::[redacted]"},
		{"detected=rsync://e.example/mod/%zz/list, bareescape", "detected=rsync://e.example[redacted], [redacted]"},
		{" padded pass ", "[redacted]"},
		{`a script's zero\u{200B}width`, "a script's [redacted]"},
		{"123456 and MMkey07, Basic MTIzNDU2Ok1Na2V5MDc=", "[redacted] and [redacted], Basic [redacted]"},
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
			for _, name := range slices.Sorted(maps.Keys(v)) { // the first URL of a header is the same in every run
				walk(v[name])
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
