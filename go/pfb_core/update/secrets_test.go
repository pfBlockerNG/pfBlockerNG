package update

import (
	"bytes"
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

// redactor is what an Update over changed settings makes of the text of a line of its output. Each changed projection's
// values replace the fixture's own, field by field.
func redactor(t *testing.T, changed map[string]map[string]any) func(text string) string {
	t.Helper()
	fx := newLoopFixture(t)
	for id, values := range changed {
		if fx.settings[id] == nil {
			fx.settings[id] = map[string]any{}
		}
		maps.Copy(fx.settings[id], values)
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

// The lines hide the known secrets (#5492): each value of a credential set, a feed's stored login, the proxy password and the MaxMind,
// ipinfo, IP2Location, TOP1M and Blacklist provider credentials, as stored, percent-encoded and as the Basic authorization they make. A URL that a
// feed fills in from its set shows as its template, as sent or as Go writes it, so that no value of the set shows in it, however short;
// without its host, a value under six bytes shows, as it does alone: path text is Core's too. Any other URL shows as it is stored: a key
// typed into it is no known secret.
func TestTheLinesHideTheKnownSecretsAndShowEachURLAsStored(t *testing.T) {
	t.Parallel()
	redact := redactor(t, map[string]map[string]any{"feeds/dnsbl": feedsOfAGroup([][2]string{
		{"Typed", "https://h.example/9876543210987654/reputation/list.txt.gz?key=to%2Fken99"},
		{"Module", "r.example::mod/folder/list"},
	}), "feeds/ipv4": {"groups": []any{map[string]any{"name": "Own", "action": "Deny_Inbound", "updateFrequency": "Never", "feeds": []any{
		map[string]any{"header": "Stored", "state": "disabled", "format": "auto", "url": "https://c.example/", "credentials": "LOWuser%2fa:LOW%2fsecret"},
		map[string]any{"header": "setfeed_7d", "state": "disabled", "format": "auto", "url": "https://t.example/setfeed_7d/{short}/list?k={long}", "credential": "my_set",
			"headers": []any{map[string]any{"name": "X-Key", "value": " key-{short} "}, map[string]any{"name": "X-Kind", "value": "plainlist"}}},
		map[string]any{"header": "Path", "state": "disabled", "format": "auto", "url": "https://p.example/{long}/list", "credential": "my_set"},
		map[string]any{"header": "Padded", "state": "disabled", "format": "auto", "url": "http://q.example/{short}/x ", "credential": "my_set"},
		map[string]any{"header": "Decoded", "state": "disabled", "format": "auto", "url": "https://d.example/{padded}/list?k={short}", "credential": "my_set"},
		map[string]any{"header": "Fragment", "state": "disabled", "format": "auto", "url": "https://f.example#{short}", "credential": "my_set"},
		map[string]any{"header": "Absent", "state": "disabled", "format": "auto", "url": "https://z.example/{short}/list", "credential": "absent_set"},
		map[string]any{"header": "Anchor", "state": "disabled", "format": "auto", "url": "https://g.example/list?k={short}#frag", "credential": "my_set"},
		map[string]any{"header": "Local", "state": "disabled", "format": "auto", "url": "file:///var/db/{short}/list", "credential": "my_set"},
		map[string]any{"header": "IDN", "state": "disabled", "format": "auto", "url": "https://bücher.example/{short}/list?k={short}", "credential": "my_set"},
		map[string]any{"header": "Accent", "state": "disabled", "format": "auto", "url": "https://u.example/é/{short}", "credential": "my_set"},
		map[string]any{"header": "Basic", "state": "disabled", "format": "auto", "url": "https://b.example/é/list", "credential": "my_set",
			"basicUser": "short", "basicPassword": "long"}}}}},
		"credentials": {"sets": []any{map[string]any{"id": "my_set", "values": []any{map[string]any{"name": "short", "value": "ab1"},
			map[string]any{"name": "long", "value": "abcdef1235="},
			map[string]any{"name": "padded", "value": " padded pass "}, map[string]any{"name": "unseen", "value": "zero\u200bwidth"}}}}},
		"extras": {"maxmindAccount": "123456", "maxmindKey": "MMkey07", "ipinfoToken": "IPtoken12", "ip2locationToken": "I2token56", "top1mToken": "TOPtoken34"},
		"ingest": {"proxyUser": "PROXYuser08", "proxyPassword": "PROXYpass09"},
		"schedule": {"categoryProviders": []any{
			map[string]any{"id": "one", "title": "One", "feed": "ftp://someuser:pass%20word@h.example/a/b", "username": "", "password": ""},
			map[string]any{"id": "three", "title": "Three", "feed": "https://h.example/a/b", "username": "onlyuser", "password": "BLsecret06"}}}})
	for _, tc := range []struct{ text, want string }{
		{"https://h.example/9876543210987654/reputation/list.txt.gz?key=to%2Fken99", "https://h.example/9876543210987654/reputation/list.txt.gz?key=to%2Fken99"},
		{"key 9876543210987654, to/ken99 or to%2Fken99", "key 9876543210987654, to/ken99 or to%2Fken99"},
		{"detected=r.example::mod/folder/list", "detected=r.example::mod/folder/list"},
		{"fetch ftp://someuser:pass%20word@h.example/a/b", "fetch ftp://someuser:pass%20word@h.example/a/b"},
		{"LOWuser%2fa:LOW%2fsecret", "[redacted]"},
		{"LOWuser%2fa, LOW%2fsecret, LOWuser/a and LOW/secret", "[redacted], [redacted], [redacted] and [redacted]"},
		{`Get "https://t.example/setfeed_7d/ab1/list?k=abcdef1235%3D": EOF`, `Get "https://t.example/setfeed_7d/{short}/list?k={long}": EOF`},
		{"detected=https://t.example/setfeed_7d/{short}/list?k={long}", "detected=https://t.example/setfeed_7d/{short}/list?k={long}"},
		{"https://p.example/abcdef1235=/list", "https://p.example/{long}/list"},
		{"served https://t.example/setfeed_7d/ab1/list, its query aside", "served https://t.example/setfeed_7d/{short}/list, its query aside"},
		{"https://d.example/padded pass/list", "https://d.example/{padded}/list"},
		{"detected=https://f.example/other/list", "detected=https://f.example/other/list"},
		{"https://xn--bcher-kva.example/ab1/list?k=ab1 or xn--bcher-kva.example/ab1/list", "https://bücher.example/{short}/list?k={short} or bücher.example/{short}/list"},
		{"fetched https://g.example/list?k=ab1, sent without its fragment", "fetched https://g.example/list?k={short}, sent without its fragment"},
		{"/var/db/ab1/list and plain text", "/var/db/ab1/list and plain text"},
		{"https://u.example/%C3%A9/ab1 or https://u.example/é/ab1", "https://u.example/é/{short} or https://u.example/é/{short}"},
		{"https://b.example/%C3%A9/list", "https://b.example/%C3%A9/list"},
		{"http://q.example/ab1/x, or after a redirect: https://q.example/ab1/x not found", "http://q.example/{short}/x, or after a redirect: https://q.example/{short}/x not found"},
		{"asked_ /setfeed_7d/ab1/list?k=abcdef1235%3D, /ab1/db/list", "asked_ /setfeed_7d/ab1/list?k=[redacted], /ab1/db/list"},
		{"X-Key is key-ab1, X-Kind is plainlist", "X-Key is [redacted], X-Kind is plainlist"},
		{"abcdef1235= and abcdef1235%3D", "[redacted] and [redacted]"},
		{"ab1 alone is a word", "ab1 alone is a word"},
		{"the padded pass", "the [redacted]"},
		{`a script's zero\u{200B}width`, "a script's [redacted]"},
		{"123456 and MMkey07, Basic MTIzNDU2Ok1Na2V5MDc=", "[redacted] and [redacted], Basic [redacted]"},
		{"IPtoken12, I2token56 and TOPtoken34", "[redacted], [redacted] and [redacted]"},
		{"PROXYuser08 PROXYpass09, Basic UFJPWFl1c2VyMDg6UFJPWFlwYXNzMDk=", "[redacted] [redacted], Basic [redacted]"},
		{"onlyuser, BLsecret06, Basic b25seXVzZXI6QkxzZWNyZXQwNg==", "[redacted], [redacted], Basic [redacted]"},
	} {
		if got := redact(tc.text); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.text, got, tc.want)
		}
	}
}

// With every feed of the Feeds page in the settings, Core's own words, folders and files, the names of the feeds and their URLs stay readable.
func TestTheFeedsOfTheCatalogHideNoWordOfCore(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../../src/usr/local/pkg/pfblockerng/core/share/feeds.bundle")
	if err != nil {
		t.Fatal(err)
	}
	_, raw, _ = bytes.Cut(raw, []byte("\n")) // the first line is the signature
	var catalog any
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	var feeds [][2]string
	seen, urls := map[string]bool{}, map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, item := range v {
				walk(item)
			}
		case map[string]any:
			if url := str(v, "url"); url != "" {
				urls[strings.TrimSpace(url)] = true // a header's other URLs too
			}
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
	for _, url := range slices.Sorted(maps.Keys(urls)) {
		lines = append(lines, "detected="+url)
	}
	for _, line := range lines {
		if got := redact(line); got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
}
