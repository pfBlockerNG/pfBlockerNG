package feedbundle

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const shipped = "../../../src/usr/local/pkg/pfblockerng/core/share/feeds.bundle"

// signer makes this test's own key the one bundles are checked with, and returns the function that signs with it.
func signer(t *testing.T) func(payload string) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	real := signingKey
	signingKey = public
	t.Cleanup(func() { signingKey = real })
	return func(payload string) []byte {
		return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(payload))) + "\n" + payload)
	}
}

// content is a small valid bundle, as a tree that a test can break.
func content(t *testing.T) map[string]any {
	t.Helper()
	var c map[string]any
	if err := json.Unmarshal([]byte(`{"format": 1, "version": "v2026-12-23.1.aaaaaaa",
	  "catalog": {
	    "credentials": {"acme": {"label": {"i18n": "acme"}, "register": "mailto:a@acme.example", "fields": {"token": {"label": {"i18n": "token"}, "secret": true}}}},
	    "ipv4": {"G4": {"description": {"i18n": "g"}, "info": [{"i18n": "note"}], "feeds": [{"header": "A", "url": "https://a.example/?k={token}",
	      "website": "http://a.example/", "script": "ip_pre_pfB_A.star", "credential": "acme",
	      "alternate": [{"header": "B", "url": "https://b.example/", "info": [{"i18n": "alt", "warning": true}]}]}]}},
	    "ipv6": {"G6": {"description": {"i18n": "g"}, "feeds": [{"header": "C", "url": "https://c.example/"}]}},
	    "dnsbl": {"D": {"description": {"i18n": "g"}, "feeds": [{"header": "D", "url": "https://d.example/"}]}}},
	  "scripts": {"ip_pre_pfB_A.star": "a", "library.star": "b"},
	  "texts": {"en": {"acme": "Acme", "token": "Token", "g": "Group", "note": "Note", "alt": "Alternate"},
	    "zh_Hant": {"g": "群組"}, "zh": {"g": "组"}, "pt": {"g": "Grupo", "note": "Nota"}, "pt_BR": {"note": "Nota do Brasil"}}}`), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// categorize gives the bundle c categories (#6106), and its first feed the facts that Core checks.
func categorize(c map[string]any) {
	category := func(id string) map[string]any {
		return map[string]any{"id": id, "label": map[string]any{"i18n": "note"}, "description": map[string]any{"i18n": "g"}}
	}
	c["categories"] = map[string]any{"ip": []any{category("cat.ip.spam")}, "dnsbl": []any{category("cat.dnsbl.ads")}}
	groups := c["catalog"].(map[string]any)
	for section, name := range map[string]string{"ipv4": "G4", "ipv6": "G6", "dnsbl": "D"} {
		id := map[bool]string{true: "cat.dnsbl.ads", false: "cat.ip.spam"}[section == "dnsbl"]
		groups[section].(map[string]any)[name].(map[string]any)["feeds"].([]any)[0].(map[string]any)["categories"] = []any{id}
	}
	maps.Copy(groups["ipv4"].(map[string]any)["G4"].(map[string]any)["feeds"].([]any)[0].(map[string]any), map[string]any{
		"license": "MIT", "license_url": "https://a.example/terms", "first_published": "2010", "first_published_url": "https://a.example/since",
		"method": "honeypot", "update_frequency": "P1D", "commercial_use": "yes", "languages": []any{"de"}, "included_in": []any{}})
}

func text(t *testing.T, c any) string {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The package ships a release that this Core takes: a real one, signed with the real key.
func TestTheShippedBundleIsARelease(t *testing.T) {
	file, err := os.ReadFile(shipped)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	if b.Version < "v2026-12-23" || len(b.Catalog) == 0 || len(b.Scripts) == 0 || len(b.TextsFor("en")) == 0 {
		t.Errorf("version %q, %d bytes of catalog, %d scripts, texts %q", b.Version, len(b.Catalog), len(b.Scripts), b.TextsFor("en"))
	}
	if b.Names().Feeds["ipv4"]["e7c19bf8-2560-4726-9d26-0dcb49c0a092"].URL == "" { // lists name their feeds by ID (#5692)
		t.Error("the shipped catalog has no Spamhaus DROP")
	}
}

// Nothing of a file is taken when any byte of it is not what the key's owner signed.
func TestOnlyTheSignedBytesAreTaken(t *testing.T) {
	sign := signer(t)
	good := sign(text(t, content(t)))
	if b, err := Open(good); err != nil || b.Version != "v2026-12-23.1.aaaaaaa" || b.Scripts["library.star"] != "b" || !strings.Contains(string(b.Catalog), "G4") {
		t.Fatalf("Open of a good bundle = %+v, %v", b, err)
	}
	with := content(t)
	categorize(with)
	with["categories"].(map[string]any)["later"] = "x" // a key that a later release adds
	if b, err := Open(sign(text(t, with))); err != nil || string(b.Categories) != text(t, with["categories"]) {
		t.Errorf("Open of a bundle with categories = %+v, %v; want them as they are (#6106)", b, err)
	}
	line, payload, _ := strings.Cut(string(good), "\n")
	other := signer(t) // from here on another key is the known one
	for name, file := range map[string]string{
		"another key": string(good), "no signature": payload, "nothing": "", "an empty first line": "\n" + payload, "a short signature": line[:40] + "\n" + payload,
	} {
		if b, err := Open([]byte(file)); err == nil || b != nil {
			t.Errorf("%s: Open = %+v, %v; want an error alone", name, b, err)
		}
	}
	for name, file := range map[string]string{
		"a changed payload": strings.Replace(string(other(payload)), "https://b.example/", "https://x.example/", 1),
		"an added byte":     string(other(payload)) + "\n",
	} {
		if b, err := Open([]byte(file)); err == nil || !strings.Contains(err.Error(), "signature") || b != nil {
			t.Errorf("%s: Open = %+v, %v; want the signature refused", name, b, err)
		}
	}
}

// A signed file that this Core cannot use is refused as a whole.
func TestASignedBundleWithAFaultIsRefused(t *testing.T) {
	sign := signer(t)
	type tree = map[string]any
	group := func(c tree, section, name string) tree { return c["catalog"].(tree)[section].(tree)[name].(tree) }
	feed := func(c tree) tree { return group(c, "ipv4", "G4")["feeds"].([]any)[0].(tree) }
	alternate := func(c tree) tree { return feed(c)["alternate"].([]any)[0].(tree) }
	set := func(c tree) tree { return c["catalog"].(tree)["credentials"].(tree)["acme"].(tree) }
	for want, change := range map[string]func(c tree){
		"format 2":                        func(c tree) { c["format"] = 2 },
		"format 0":                        func(c tree) { delete(c, "format") },
		`version "v1"`:                    func(c tree) { c["version"] = "v1" },
		`version "v2026-12-23.0.aaaaaaa"`: func(c tree) { c["version"] = "v2026-12-23.0.aaaaaaa" },
		"ipv6: no group":                  func(c tree) { delete(c["catalog"].(tree), "ipv6") },
		`"a b" is not a group`:            func(c tree) { c["catalog"].(tree)["ipv4"].(tree)["a b"] = group(c, "ipv4", "G4") },
		`into Go string within "/ipv4/G4/feeds/0/website"`: func(c tree) { feed(c)["website"] = 1 },
		"D: no feed":                        func(c tree) { group(c, "dnsbl", "D")["feeds"] = []any{} },
		`"../x" is not a header`:            func(c tree) { feed(c)["header"] = "../x" },
		`"a|b" is not a header`:             func(c tree) { alternate(c)["header"] = "a|b" },
		`"file:///etc/passwd" is not`:       func(c tree) { feed(c)["url"] = "file:///etc/passwd" },
		`"mailto:a@b" is not a web`:         func(c tree) { alternate(c)["url"] = "mailto:a@b" },
		`"javascript:alert(1)" is not`:      func(c tree) { feed(c)["website"] = "javascript:alert(1)" },
		`"https://x/\"onclick" is not`:      func(c tree) { alternate(c)["donate"] = `https://x/"onclick` },
		`"javascript:2" is not`:             func(c tree) { feed(c)["contact"] = "javascript:2" },
		`"javascript:3" is not`:             func(c tree) { feed(c)["delist"] = "javascript:3" },
		`"javascript:4" is not`:             func(c tree) { feed(c)["register"] = "javascript:4" },
		`no English text for "note"`:        func(c tree) { delete(c["texts"].(tree)["en"].(tree), "note") },
		"B: an alternate has no alternates": func(c tree) { alternate(c)["alternate"] = []any{tree{"header": "../z", "url": "javascript:5"}} },
		"format 3":                          func(c tree) { c["format"], c["scripts"] = 3, []any{} }, // the rest may have another form
		`"javascript:1" is not`:             func(c tree) { set(c)["register"] = "javascript:1" },
		"ip_pre_pfB_Gone.star is not a":     func(c tree) { feed(c)["script"] = "ip_pre_pfB_Gone.star" },
		"gone: no credential set":           func(c tree) { feed(c)["credential"] = "gone" },
		`"../../etc/x.star" is not a`:       func(c tree) { c["scripts"].(tree)["../../etc/x.star"] = "x" },
		`"ip_pre_mine.star" is not a`:       func(c tree) { c["scripts"].(tree)["ip_pre_mine.star"] = "x" },
		`"ip_pre_pfB_x.sh" is not a`:        func(c tree) { c["scripts"].(tree)["ip_pre_pfB_x.sh"] = "x" },
		`no English text for "alt"`:         func(c tree) { delete(c["texts"].(tree)["en"].(tree), "alt") },
		`no English text for "acme"`:        func(c tree) { delete(c["texts"].(tree)["en"].(tree), "acme") },
		`"https:///x" is not`:               func(c tree) { feed(c)["url"] = "https:///x" },
		`"https://x/ y" is not`:             func(c tree) { feed(c)["website"] = "https://x/ y" },
		`"https://x/<b>" is not`:            func(c tree) { feed(c)["website"] = "https://x/<b>" },
		`no English text for "token"`:       func(c tree) { delete(c["texts"].(tree)["en"].(tree), "token") },
		`no English text for ""`:            func(c tree) { delete(group(c, "ipv6", "G6"), "description") },
	} {
		c := content(t)
		change(c)
		if b, err := Open(sign(text(t, c))); err == nil || !strings.Contains(err.Error(), want) || b != nil {
			t.Errorf("Open = %+v, %v; want an error with %s", b, err, want)
		}
	}
	for name, payload := range map[string]string{"no JSON": "x", "an array": "[]", "a repeated key": strings.Replace(text(t, content(t)), "{", `{"format":1,`, 1)} {
		if b, err := Open(sign(payload)); err == nil || b != nil {
			t.Errorf("%s: Open = %+v, %v; want an error", name, b, err)
		}
	}
	category := func(c tree) tree { return c["categories"].(tree)["ip"].([]any)[0].(tree) }
	for want, change := range map[string]func(c tree){ // of a release with categories and facts (#6106)
		`within "/dnsbl"`:                            func(c tree) { c["categories"].(tree)["dnsbl"] = "x" },
		`within "/ip/0/id"`:                          func(c tree) { category(c)["id"] = 1 },
		`no English text for "l"`:                    func(c tree) { category(c)["label"] = tree{"i18n": "l"} },
		`no English text for ""`:                     func(c tree) { delete(category(c), "description") },
		`C: "cat.dnsbl.ads" is not a category`:       func(c tree) { group(c, "ipv6", "G6")["feeds"].([]any)[0].(tree)["categories"] = []any{"cat.dnsbl.ads"} },
		`A: no category`:                             func(c tree) { feed(c)["categories"] = []any{} },
		`within "/ipv4/G4/feeds/0/languages"`:        func(c tree) { feed(c)["languages"] = "de" },
		`"no_NO!" is not a language`:                 func(c tree) { feed(c)["languages"] = []any{"no_NO!"} },
		`within "/ipv4/G4/feeds/0/categories"`:       func(c tree) { feed(c)["categories"] = "x" },
		`within "/ipv4/G4/feeds/0/included_in"`:      func(c tree) { feed(c)["included_in"] = "x" },
		`within "/ipv4/G4/feeds/0/license"`:          func(c tree) { feed(c)["license"] = []any{} },
		`within "/ipv4/G4/feeds/0/method"`:           func(c tree) { feed(c)["method"] = 1 },
		`within "/ipv4/G4/feeds/0/first_published"`:  func(c tree) { feed(c)["first_published"] = 2010 },
		`within "/ipv4/G4/feeds/0/update_frequency"`: func(c tree) { feed(c)["update_frequency"] = 1 },
		`within "/ipv4/G4/feeds/0/commercial_use"`:   func(c tree) { feed(c)["commercial_use"] = true },
		`"javascript:6" is not`:                      func(c tree) { feed(c)["license_url"] = "javascript:6" },
		`"javascript:7" is not`:                      func(c tree) { feed(c)["first_published_url"] = "javascript:7" },
	} {
		c := content(t)
		categorize(c)
		change(c)
		if b, err := Open(sign(text(t, c))); err == nil || !strings.Contains(err.Error(), want) || b != nil {
			t.Errorf("Open = %+v, %v; want an error with %s", b, err, want)
		}
	}
	c := content(t) // a key that a later release adds, which changes nothing for this Core
	c["later"], feed(c)["later"] = 1, "x"
	if _, err := Open(sign(text(t, c))); err != nil {
		t.Errorf("a bundle with an unknown key: %v, want it taken", err)
	}
	feed(c)["status"], feed(c)["credential"] = "discontinued", "gone" // the feeds repository releases such a feed
	if _, err := Open(sign(text(t, c))); err != nil {
		t.Errorf("a bundle whose discontinued feed names a removed credential set: %v, want it taken", err)
	}
}

// Of the shipped copy and the kept one, the newer valid one is used; a broken copy never replaces a good one.
func TestTheNewerValidCopyIsUsed(t *testing.T) {
	sign := signer(t)
	dir := t.TempDir()
	first, second := filepath.Join(dir, "shipped"), filepath.Join(dir, "kept")
	write := func(path, version string) {
		file := []byte("broken")
		if version != "broken" {
			c := content(t)
			c["version"] = version
			file = sign(text(t, c))
		}
		if err := os.WriteFile(path, file, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ a, b, want string }{
		{"v2026-12-23.1.aaaaaaa", "v2026-12-24.1.bbbbbbb", "v2026-12-24.1.bbbbbbb"},
		{"v2026-12-24.1.aaaaaaa", "v2026-12-23.9.bbbbbbb", "v2026-12-24.1.aaaaaaa"},
		{"v2026-12-23.9.aaaaaaa", "v2026-12-23.10.bbbbbbb", "v2026-12-23.10.bbbbbbb"}, // a number, not text
		{"v2026-12-23.10.aaaaaaa", "v2026-12-23.9.bbbbbbb", "v2026-12-23.10.aaaaaaa"},
		{"v2026-12-23.1.aaaaaaa", "v2026-12-23.1.bbbbbbb", "v2026-12-23.1.aaaaaaa"}, // as new: the first
		{"v2026-12-23.1.aaaaaaa", "broken", "v2026-12-23.1.aaaaaaa"},
		{"broken", "v2026-12-23.1.bbbbbbb", "v2026-12-23.1.bbbbbbb"},
		{"broken", "broken", ""},
	} {
		write(first, tc.a)
		write(second, tc.b)
		var log strings.Builder
		b := Newest(func(format string, args ...any) { fmt.Fprintf(&log, format+"\n", args...) }, first, second)
		if got := ""; b != nil && b.Version != tc.want || b == nil && tc.want != got {
			t.Errorf("of %s and %s: %+v, want %q", tc.a, tc.b, b, tc.want)
		}
		if want := strings.Count(tc.a+tc.b, "broken"); strings.Count(log.String(), "\n") != want {
			t.Errorf("of %s and %s the log is %q, want %d lines", tc.a, tc.b, &log, want)
		}
		if tc.b == "broken" && !strings.Contains(log.String(), second+": the signature does not match") {
			t.Errorf("the log is %q, want the file and why", &log)
		}
	}
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	write(first, "v2026-12-23.1.aaaaaaa")
	if b := Newest(t.Errorf, first, second); b == nil { // no kept copy is no fault to log
		t.Error("with the shipped copy alone, none is used")
	}
}

// A text missing in a locale comes from the wider one, and at last from English.
func TestTextsFallBackToEnglish(t *testing.T) {
	b, err := Open(signer(t)(text(t, content(t))))
	if err != nil {
		t.Fatal(err)
	}
	english := map[string]string{"acme": "Acme", "token": "Token", "g": "Group", "note": "Note", "alt": "Alternate"}
	with := func(more map[string]string) map[string]string {
		m := maps.Clone(english)
		maps.Copy(m, more)
		return m
	}
	for locale, want := range map[string]map[string]string{
		"": english, "en": english, "en_US": english, "de": english, "../en": english,
		"zh-Hant-TW": with(map[string]string{"g": "群組"}),
		"pt":         with(map[string]string{"g": "Grupo", "note": "Nota"}), "pt_PT": with(map[string]string{"g": "Grupo", "note": "Nota"}),
		"pt_BR": with(map[string]string{"g": "Grupo", "note": "Nota do Brasil"}), "pt-BR": with(map[string]string{"g": "Grupo", "note": "Nota do Brasil"}),
	} {
		if got := b.TextsFor(locale); !maps.Equal(got, want) {
			t.Errorf("TextsFor(%q) = %q, want %q", locale, got, want)
		}
	}
	if !maps.Equal(b.Texts["en"], english) {
		t.Error("TextsFor changed the bundle's own texts")
	}
}

// WHEN the catalog gives its feeds IDs THEN Catalog names the source and the script of each, an alternate's too, by kind and ID. A
// feed without an ID, as in a release before they had one, is in none.
func TestTheCatalogNamesEachFeedsSourceByItsID(t *testing.T) {
	sign := signer(t)
	c := content(t)
	groups := c["catalog"].(map[string]any)
	feed := groups["ipv4"].(map[string]any)["G4"].(map[string]any)["feeds"].([]any)[0].(map[string]any)
	feed["id"], feed["basic"], feed["headers"] = "a", []string{"user", "token"}, map[string]string{"X-Key": "{token}"}
	feed["alternate"].([]any)[0].(map[string]any)["id"] = "b"
	groups["dnsbl"].(map[string]any)["D"].(map[string]any)["feeds"].([]any)[0].(map[string]any)["id"] = "d"
	b, err := Open(sign(text(t, c)))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]Source{
		"ipv4": {"a": {URL: "https://a.example/?k={token}", Credential: "acme", BasicUser: "user", BasicPassword: "token",
			Headers: map[string]string{"X-Key": "{token}"}, Script: "ip_pre_pfB_A.star"}, "b": {URL: "https://b.example/"}},
		"ipv6":  {},
		"dnsbl": {"d": {URL: "https://d.example/"}},
	}
	if got := b.Names().Feeds; text(t, got) != text(t, want) {
		t.Errorf("Feeds = %s\nwant    %s", text(t, got), text(t, want))
	}
	if (*Bundle)(nil).Names().Feeds != nil {
		t.Error("no bundle names a feed")
	}
}
