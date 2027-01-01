package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

// theSet is a credential set "acme" whose user holds a value no request can carry as a user, and whose empty holds none.
const theSet = `"credentials":{"sets":[{"id":"acme","values":[{"name":"key","value":"hunter2"},{"name":"user","value":"hunter2:x"},{"name":"empty","value":""}]}]}`

// referring is a document of one IPv4 group of the given action, whose only feed has the given members, beside theSet.
func referring(action, members string) string {
	return `{` + theSet + `,"feeds/ipv4":` + feedOf(action, members) + `}`
}

// feedOf is the feeds projection of a group of the given action, whose only feed has the given members.
func feedOf(action, members string) string {
	return `{"feeds":[` + feedJSON("h", members) + `],"groups":[{"name":"g","action":"` + action + `","entries":[` + entryJSON("h") + `]}]}`
}

// switchedOff is doc with its feed off in the group.
func switchedOff(doc string) string {
	return strings.Replace(doc, `"ref":`, `"enabled":false,"ref":`, 1)
}

// wantVerdict checks a report that passes (code "") or refuses field alone, with these params, and that it shows no secret.
func wantVerdict(t *testing.T, exit int, stdout, stderr, field, code string, params map[string]any) {
	t.Helper()
	if strings.Contains(stdout+stderr, "hunter2") {
		t.Errorf("the check shows a secret: stdout %q, stderr %q", stdout, stderr)
	}
	if exit == 2 {
		t.Fatalf("exit 2, stderr %q", stderr)
	}
	errs := report(t, stdout).FieldErrors
	if code == "" {
		if exit != 0 || len(errs) != 0 {
			t.Errorf("exit %d, field errors %+v; want 0 and none", exit, errs)
		}
		return
	}
	if exit != 1 || len(errs) != 1 || errs[0].Field != field || errs[0].Code != code || !reflect.DeepEqual(errs[0].Params, params) {
		t.Errorf("exit %d, field errors %+v; want 1 and %s refused alone as %s %v", exit, errs, field, code, params)
	}
}

// #4549: a feed that is on may name only a credential set that exists, and only fields of it that hold a usable value, as the
// Update asks for at the download. One that is off, or in a group that is off, makes no download.
func TestCheckSettingsRefusesACredentialAnUpdateCouldNotUse(t *testing.T) {
	const where = "feeds/ipv4.feeds[0].credential"
	unknown := map[string]any{"set": "gone"}
	missing := func(fields ...any) map[string]any { return map[string]any{"set": "acme", "fields": fields} }
	const gone = `"url":"https://a.example/l","credential":"gone"`
	for name, tc := range map[string]struct {
		doc, code string
		params    map[string]any
	}{
		"a set that exists":   {referring("Deny_Both", `"url":"https://a.example/{key}","credential":"acme"`), "", nil},
		"no set":              {referring("Deny_Both", `"url":"https://a.example/l"`), "", nil},
		"a set that does not": {referring("Deny_Both", gone), "unknown_credential_set", unknown},
		"on hold":             {referring("Deny_Both", gone+`,"state":"hold"`), "unknown_credential_set", unknown},
		"a feed that is off":  {switchedOff(referring("Deny_Both", gone)), "", nil},
		"a group that is off": {referring("Disabled", gone), "", nil},
		"a field of the URL": {referring("Deny_Both", `"url":"https://a.example/{no}","credential":"acme"`), "credential_fields_missing",
			missing("no")},
		"a field of a header": {referring("Deny_Both", `"url":"https://a.example/l","credential":"acme","headers":[{"name":"K","value":"{no}"}]`),
			"credential_fields_missing", missing("no")},
		"the Basic user and more": {referring("Deny_Both", `"url":"https://a.example/{key}","credential":"acme","basicUser":"no2","basicPassword":"no1"`),
			"credential_fields_missing", missing("no1", "no2")},
		"a field without a value": {referring("Deny_Both", `"url":"https://a.example/{empty}","credential":"acme"`), "credential_fields_missing",
			missing("empty")},
		"a value no user can have": {referring("Deny_Both", `"url":"https://a.example/l","credential":"acme","basicUser":"user"`),
			"credential_fields_missing", missing("user")},
	} {
		t.Run(name, func(t *testing.T) {
			exit, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, tc.doc)
			wantVerdict(t, exit, stdout, stderr, where, tc.code, tc.params)
			exit, stdout, stderr = checkAgainst(t, `{}`, tc.doc)
			wantVerdict(t, exit, stdout, stderr, where, tc.code, tc.params)
		})
	}
}

// #4549: the settings in force may hold such a feed, which Core loads: it refuses no other change. What makes a reference
// worse is refused, whichever side of it changed.
func TestCheckSettingsAcceptsAMissingCredentialThatWasInForce(t *testing.T) {
	const where = "feeds/ipv4.feeds[0].credential"
	feed := func(url, credential string) string {
		return referring("Deny_Both", `"url":"https://a.example/`+url+`","credential":"`+credential+`"`)
	}
	noSets := func(doc string) string { return strings.Replace(doc, theSet, `"credentials":{}`, 1) }
	for name, tc := range map[string]struct {
		current, candidate, code string
		params                   map[string]any
	}{
		"the same set":   {feed("l", "gone"), feed("other", "gone"), "", nil},
		"another set":    {feed("l", "gone"), feed("l", "lost"), "unknown_credential_set", map[string]any{"set": "lost"}},
		"the same field": {feed("{a}", "acme"), feed("{a}?x", "acme"), "", nil},
		"fewer fields":   {feed("{a}/{b}", "acme"), feed("{b}", "acme"), "", nil},
		"one more field": {feed("{a}", "acme"), feed("{a}/{b}", "acme"), "credential_fields_missing",
			map[string]any{"set": "acme", "fields": []any{"b"}}},
		"the set removed":            {feed("{key}", "acme"), noSets(feed("{key}", "acme")), "unknown_credential_set", map[string]any{"set": "acme"}},
		"the feed was off and is on": {switchedOff(feed("l", "gone")), feed("l", "gone"), "unknown_credential_set", map[string]any{"set": "gone"}},
		"the group was off and is on": {strings.Replace(feed("l", "gone"), "Deny_Both", "Disabled", 1), feed("l", "gone"), "unknown_credential_set",
			map[string]any{"set": "gone"}},
		"the feed renamed": {feed("l", "gone"), strings.Replace(feed("l", "gone"), `"name":"h"`, `"name":"i"`, 1), "", nil},
		"another feed of its name": {strings.ReplaceAll(feed("l", "gone"), feedID("h"), feedID("i")), feed("l", "gone"), "unknown_credential_set",
			map[string]any{"set": "gone"}},
		"the same feed in another type": {strings.Replace(feed("l", "gone"), "feeds/ipv4", "feeds/ipv6", 1), feed("l", "gone"), "unknown_credential_set",
			map[string]any{"set": "gone"}},
	} {
		t.Run(name, func(t *testing.T) {
			exit, stdout, stderr := checkAgainst(t, tc.current, tc.candidate)
			wantVerdict(t, exit, stdout, stderr, where, tc.code, tc.params)
		})
	}
}

// #4549, #5692: a field that the feeds catalog renamed has its value by each name, as the Update reads it.
func TestCheckSettingsFindsARenamedCredentialField(t *testing.T) {
	savedShare, savedCatalog := coreShare, feedbundle.InstalledCatalog
	defer func() { coreShare, feedbundle.InstalledCatalog = savedShare, savedCatalog }()
	coreShare = func() (string, error) { return "/core/share", nil }
	feedbundle.InstalledCatalog = func(share, state string) feedbundle.Catalog {
		if share != "/core/share" || state != share {
			t.Errorf("the renamed fields come from %q and %q, want Core's share alone", share, state)
		}
		return feedbundle.Catalog{Renamed: map[string]map[string][]string{"acme": {"token": {"key"}}}}
	}
	feed := func(field string) string {
		return referring("Deny_Both", `"url":"https://a.example/{`+field+`}","credential":"acme"`)
	}
	const where = "feeds/ipv4.feeds[0].credential"
	for _, current := range []string{`{}`, feed("key")} {
		exit, stdout, stderr := checkAgainst(t, current, feed("token"))
		wantVerdict(t, exit, stdout, stderr, where, "", nil)
		exit, stdout, stderr = checkAgainst(t, current, feed("no"))
		wantVerdict(t, exit, stdout, stderr, where, "credential_fields_missing", map[string]any{"set": "acme", "fields": []any{"no"}})
	}
}

// #5692: a feed of the feeds catalog is checked with the catalog's source and script, as an Update runs it, and a variant of one with its own.
func TestCheckSettingsChecksWhatAFeedTakesFromTheCatalog(t *testing.T) {
	savedShare, savedCatalog := coreShare, feedbundle.InstalledCatalog
	defer func() { coreShare, feedbundle.InstalledCatalog = savedShare, savedCatalog }()
	coreShare = func() (string, error) { return packageShare, nil }
	feedbundle.InstalledCatalog = func(string, string) feedbundle.Catalog {
		return feedbundle.Catalog{Feeds: map[string]map[string]feedbundle.Source{"ipv4": {
			feedID("h"): {URL: "https://b.example/{token}", Credential: "gone", Script: "ip_pre_pfB_AWS_EU.star"}}}}
	}
	scripts := filepath.Join(t.TempDir(), "scripts.json")
	if err := os.WriteFile(scripts, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--check-settings", "--list-scripts", scripts}
	const feed = "feeds/ipv4.feeds[0]"
	doc := referring("Deny_Both", `"url":"https://a.example/l","preScript":"ip_pre_pfB_Former.star"`)
	exit, stdout, stderr := runCheckSettings(t, args, doc)
	wantVerdict(t, exit, stdout, stderr, feed+".credential", "unknown_credential_set", map[string]any{"set": "gone"})
	variant := strings.Replace(strings.ReplaceAll(doc, feedID("h"), feedID("variant")), `"url"`, `"catalogFeed":"`+feedID("h")+`","url"`, 1)
	exit, stdout, stderr = runCheckSettings(t, args, variant)
	wantVerdict(t, exit, stdout, stderr, feed+".preScript", "unknown_list_script", map[string]any{"script": "ip_pre_pfB_Former.star"})

	// The settings in force are looked at the same way, so what a new catalog asks for refuses no other change
	current := filepath.Join(t.TempDir(), "current.json")
	if err := os.WriteFile(current, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	exit, stdout, stderr = runCheckSettings(t, append(args, "--current-settings", current), doc)
	wantVerdict(t, exit, stdout, stderr, feed, "", nil)
}

// #4549: a list script's name must be that of a script the administrator has, which the platform names, or of one Core ships,
// and of the group's type and slot. A platform that names none gets no such check.
func TestCheckSettingsRefusesAListScriptThatDoesNotExist(t *testing.T) {
	saved := coreShare
	defer func() { coreShare = saved }()
	coreShare = func() (string, error) { return packageShare, nil }

	path := filepath.Join(t.TempDir(), "scripts.json")
	if err := os.WriteFile(path, []byte(`["ip_pre_mine.star","ip_post_mine.sh","dnsbl_pre_mine.py"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	const on = `"url":"https://a.example/l"`
	pre := func(name string) string { return `"preScript":"` + name + `",` }
	const gone = "unknown_list_script"
	for name, tc := range map[string]struct{ doc, field, script string }{
		"none":                        {referring("Deny_Both", on), "", ""},
		"0, which is no name":         {referring("Deny_Both", pre("0")+on), "", ""},
		"the administrator's":         {referring("Deny_Both", pre("ip_pre_mine.star")+`"postScript":"ip_post_mine.sh",`+on), "", ""},
		"a shipped one":               {referring("Deny_Both", pre("ip_pre_pfB_AWS_EU.star")+on), "", ""},
		"a shipped one of no release": {referring("Deny_Both", pre("ip_pre_pfB_Gone.star")+on), "preScript", "ip_pre_pfB_Gone.star"},
		"one that does not exist":     {referring("Deny_Both", pre("ip_pre_gone.star")+on), "preScript", "ip_pre_gone.star"},
		"a post-script that does not": {referring("Deny_Both", `"postScript":"ip_post_gone.sh",`+on), "postScript", "ip_post_gone.sh"},
		"one of the other slot":       {referring("Deny_Both", pre("ip_post_mine.sh")+on), "preScript", "ip_post_mine.sh"},
		"one of the other type":       {referring("Deny_Both", pre("dnsbl_pre_mine.py")+on), "preScript", "dnsbl_pre_mine.py"},
		"a group that is off":         {referring("Disabled", pre("ip_pre_gone.star")+on), "", ""},
		"a feed on hold":              {referring("Deny_Both", pre("ip_pre_gone.star")+on+`,"state":"hold"`), "preScript", "ip_pre_gone.star"},
		"a feed that is off":          {switchedOff(referring("Deny_Both", pre("ip_pre_gone.star")+on)), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			code, params := "", map[string]any(nil)
			if tc.field != "" {
				code, params = gone, map[string]any{"script": tc.script}
			}
			exit, stdout, stderr := runCheckSettings(t, []string{"--check-settings", "--list-scripts", path}, tc.doc)
			wantVerdict(t, exit, stdout, stderr, "feeds/ipv4.feeds[0]."+tc.field, code, params)
			exit, stdout, stderr = runCheckSettings(t, []string{"--check-settings"}, tc.doc)
			wantVerdict(t, exit, stdout, stderr, "", "", nil)
		})
	}

	// The names are those there will be: a list in force whose script is gone from them is refused too.
	current := filepath.Join(t.TempDir(), "current.json")
	doc := referring("Deny_Both", pre("ip_pre_gone.star")+on)
	if err := os.WriteFile(current, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	exit, stdout, stderr := runCheckSettings(t, []string{"--check-settings", "--current-settings", current, "--list-scripts", path}, doc)
	wantVerdict(t, exit, stdout, stderr, "feeds/ipv4.feeds[0].preScript", gone, map[string]any{"script": "ip_pre_gone.star"})
}

// #4549: without the names, or without Core's own scripts, there is no verdict on a script: exit 2 and the reason.
func TestCheckSettingsRefusesListScriptsItCannotUse(t *testing.T) {
	saved := coreShare
	defer func() { coreShare = saved }()
	names := func(content string) string {
		path := filepath.Join(t.TempDir(), "scripts.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good, missing := names(`[]`), filepath.Join(t.TempDir(), "missing.json")
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel(here, good)
	if err != nil {
		t.Fatal(err)
	}
	badBundle := t.TempDir()
	if err := os.WriteFile(filepath.Join(badBundle, "feeds.bundle"), []byte("no bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		share string
		args  []string
	}{
		"no JSON":                  {packageShare, []string{"--check-settings", "--list-scripts", names(`ip_pre_a.sh`)}},
		"null":                     {packageShare, []string{"--check-settings", "--list-scripts", names(`null`)}},
		"no list of names":         {packageShare, []string{"--check-settings", "--list-scripts", names(`[1]`)}},
		"more after the list":      {packageShare, []string{"--check-settings", "--list-scripts", names(`[] []`)}},
		"a missing file":           {packageShare, []string{"--check-settings", "--list-scripts", missing}},
		"a relative path":          {packageShare, []string{"--check-settings", "--list-scripts", relative}},
		"no feeds bundle":          {t.TempDir(), []string{"--check-settings", "--list-scripts", good}},
		"a feeds bundle not valid": {badBundle, []string{"--check-settings", "--list-scripts", good}},
		"without --check-settings": {packageShare, coreArgs(scratchDir(t), "run", "--list-scripts", good)},
	} {
		coreShare = func() (string, error) { return tc.share, nil }
		code, stdout, stderr := runCheckSettings(t, tc.args, `{}`)
		if code != 2 || stdout != "" || stderr == "" || strings.Contains(stderr, "not defined") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2 and the reason", name, code, stdout, stderr)
		}
	}
}

// #4549: only the check refuses such a reference. Core loads settings that hold it, and a save takes them: a box with a leftover goes on.
func TestCoreItselfTakesAMissingCredential(t *testing.T) {
	doc := referring("Deny_Both", `"url":"https://a.example/l","credential":"gone"`)
	if exit, stdout, _ := runCheckSettings(t, []string{"--check-settings"}, doc); exit != 1 {
		t.Fatalf("the check: exit %d, stdout %q; want 1", exit, stdout)
	}
	if fields, _ := saveOver(t, doc, `{"feeds/ipv4":`+
		feedOf("Deny_Both", `"url":"https://a.example/m","credential":"lost"`)+`}`); fields != nil {
		t.Errorf("a save over the settings refuses %q, want it taken", fields)
	}
}

// #4549: the place named is the one in the document given, beside a group that a load leaves out, and for a DNSBL group too.
func TestAMissingReferenceNamesTheRowOfTheDocument(t *testing.T) {
	doc := `{"feeds/dnsbl":{"feeds":[` + feedJSON("other") + `,` + feedJSON("h", `"url":"https://a.example/l","credential":"gone"`) + `],` +
		`"groups":[{"name":"!!!"},{"name":"g","action":"unbound","entries":[` + entryJSON("h") + `]}]}}`
	exit, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, doc)
	wantVerdict(t, exit, stdout, stderr, "feeds/dnsbl.feeds[1].credential", "unknown_credential_set", map[string]any{"set": "gone"})

	saved := coreShare
	defer func() { coreShare = saved }()
	coreShare = func() (string, error) { return packageShare, nil }
	scripts := filepath.Join(t.TempDir(), "scripts.json")
	if err := os.WriteFile(scripts, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	const script = `"url":"https://a.example/l","preScript":"ip_pre_gone.star"`
	doc = `{"feeds/ipv4":{"feeds":[` + feedJSON("off", script) + `,` + feedJSON("on", script) + `],` +
		`"groups":[{"name":"g","action":"Deny_Both","entries":[` + entryJSON("off", `"enabled":false`) + `,` + entryJSON("on") + `]}]}}`
	exit, stdout, stderr = runCheckSettings(t, []string{"--check-settings", "--list-scripts", scripts}, doc)
	wantVerdict(t, exit, stdout, stderr, "feeds/ipv4.feeds[1].preScript", "unknown_list_script", map[string]any{"script": "ip_pre_gone.star"})
	doc = `{"feeds/ipv4":{"groups":[{"name":"!!!"},{"name":"g","action":"Deny_Both",` +
		`"entries":[{"kind":"country","ref":"NL","name":"NL","preScript":"ip_pre_gone.star"}]}]}}`
	exit, stdout, stderr = runCheckSettings(t, []string{"--check-settings", "--list-scripts", scripts}, doc)
	wantVerdict(t, exit, stdout, stderr, "feeds/ipv4.groups[1].entries[0].preScript", "unknown_list_script",
		map[string]any{"script": "ip_pre_gone.star"})
}

// #4549: every feed type is checked, in the candidate and in the settings in force, and a missing set and a missing script are both reported.
func TestCheckSettingsChecksTheReferencesOfEveryFeedType(t *testing.T) {
	saved := coreShare
	defer func() { coreShare = saved }()
	coreShare = func() (string, error) { return packageShare, nil }
	scripts, current := filepath.Join(t.TempDir(), "scripts.json"), filepath.Join(t.TempDir(), "current.json")
	for kind, tc := range map[string]struct{ action, mine, gone string }{
		"ipv4":  {"Deny_Both", "ip_post_mine.star", "ip_pre_gone.star"},
		"ipv6":  {"Deny_Both", "ip_post_mine.star", "ip_pre_gone.star"},
		"dnsbl": {"unbound", "dnsbl_post_mine.star", "dnsbl_pre_gone.star"},
	} {
		doc := `{"feeds/` + kind + `":` +
			feedOf(tc.action, `"preScript":"`+tc.gone+`","postScript":"`+tc.mine+`","url":"https://a.example/l","credential":"gone"`) + `}`
		for path, content := range map[string]string{scripts: `["` + tc.mine + `"]`, current: doc} {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		set, script := "feeds/"+kind+".feeds[0].credential", "feeds/"+kind+".feeds[0].preScript"
		for _, run := range []struct {
			args []string
			want []string
		}{
			{[]string{"--check-settings", "--list-scripts", scripts}, []string{set, script}},
			{[]string{"--check-settings", "--list-scripts", scripts, "--current-settings", current}, []string{script}},
		} {
			_, stdout, _ := runCheckSettings(t, run.args, doc)
			var fields []string
			for _, e := range report(t, stdout).FieldErrors {
				fields = append(fields, e.Field)
			}
			if !reflect.DeepEqual(fields, run.want) {
				t.Errorf("%s, %v: refuses %q, want %q", kind, run.args, fields, run.want)
			}
		}
	}
}

// #4549: a reference is looked up once every field is valid on its own.
func TestAFieldErrorComesBeforeAMissingReference(t *testing.T) {
	doc := strings.Replace(referring("Deny_Both", `"url":"https://a.example/l","credential":"gone"`), "{", `{"dns":{"decisionCacheMax":"x"},`, 1)
	_, stdout, _ := runCheckSettings(t, []string{"--check-settings"}, doc)
	errs := report(t, stdout).FieldErrors
	if len(errs) != 1 || errs[0].Field != "dns.decisionCacheMax" {
		t.Errorf("field errors %+v, want the invalid field's alone", errs)
	}
}

// #6816: while the CrowdSec bouncer is on, its LAPI URL is one that the bouncer starts with. The settings in force may hold another, which Core
// loads: it refuses no other change.
func TestCheckSettingsRefusesALAPIURLTheBouncerWouldNotTake(t *testing.T) {
	const good = "https://lapi.example:8080/"
	crowdSec := func(enabled bool, url string) string {
		return fmt.Sprintf(`{"crowdsec":{"enabled":%t,"lapiUrl":%q,"apiKey":"k"}}`, enabled, url)
	}
	const refused = "invalid_http_url"
	for name, tc := range map[string]struct{ current, doc, code string }{
		"a URL":                     {`{}`, crowdSec(true, good), ""},
		"none":                      {`{}`, crowdSec(true, ""), refused},
		"no scheme":                 {`{}`, crowdSec(true, "lapi.example:8080"), refused},
		"another scheme":            {`{}`, crowdSec(true, "ftp://lapi.example/"), refused},
		"no host":                   {`{}`, crowdSec(true, "http://:8080/"), refused},
		"credentials":               {`{}`, crowdSec(true, "https://u:hunter2@lapi.example/"), refused},
		"a query":                   {`{}`, crowdSec(true, good+"?a=hunter2"), refused},
		"a fragment":                {`{}`, crowdSec(true, good+"#a"), refused},
		"a space":                   {`{}`, crowdSec(true, good+"a b"), refused},
		"port 0":                    {`{}`, crowdSec(true, "http://lapi.example:0/"), refused}, // #6839: an address that is never reached
		"a port past the last":      {`{}`, crowdSec(true, "http://192.0.2.1:80800/"), refused},
		"a no-break space":          {`{}`, crowdSec(true, "http://lapi.example\u00a0/"), refused},
		"a control character":       {`{}`, crowdSec(true, "http://lapi\u0080.example/"), refused},
		"the last port":             {`{}`, crowdSec(true, "http://192.0.2.1:65535/"), ""},
		"no port after the colon":   {`{}`, crowdSec(true, "http://lapi.example:/"), ""},
		"a name with an accent":     {`{}`, crowdSec(true, "http://l\u00e4pi.example/a\u00a0b"), ""},
		"port 0 in force":           {crowdSec(true, "http://lapi.example:0/"), crowdSec(true, "http://lapi.example:0/"), ""},
		"off":                       {`{}`, crowdSec(false, "x"), ""},
		"in force":                  {crowdSec(true, "x"), crowdSec(true, "x"), ""},
		"in force, and another one": {crowdSec(true, "x"), crowdSec(true, "y"), refused},
		"in force, off until now":   {crowdSec(false, "x"), crowdSec(true, "x"), refused},
	} {
		t.Run(name, func(t *testing.T) {
			exit, stdout, stderr := checkAgainst(t, tc.current, tc.doc)
			wantVerdict(t, exit, stdout, stderr, "crowdsec.lapiUrl", tc.code, nil)
			if tc.current == `{}` {
				exit, stdout, stderr = runCheckSettings(t, []string{"--check-settings"}, tc.doc)
				wantVerdict(t, exit, stdout, stderr, "crowdsec.lapiUrl", tc.code, nil)
			}
		})
	}
}

// #6821: the errors of the reference checks come in schema order, whichever check finds them.
func TestCheckSettingsOrdersTheReferenceErrorsByProjection(t *testing.T) {
	saved := coreShare
	defer func() { coreShare = saved }()
	coreShare = func() (string, error) { return packageShare, nil }
	feeds := func(kind, script string) string {
		return `"feeds/` + kind + `":{"feeds":[` + feedJSON("F", `"url":"https://example.org/f","credential":"none","preScript":"`+script+`"`) +
			`],"groups":[{"name":"A","action":"Deny_Both","listClass":"deny","entries":[` + entryJSON("F") + `]}]}`
	}
	names := filepath.Join(t.TempDir(), "scripts.json")
	if err := os.WriteFile(names, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stdout, stderr := runCheckSettings(t, []string{"--check-settings", "--list-scripts", names},
		`{"crowdsec":{"enabled":true,"lapiUrl":"x"},`+feeds("ipv6", "ip_pre_x.star")+`,`+feeds("ipv4", "ip_pre_x.star")+`}`)
	var got []string
	for _, e := range report(t, stdout).FieldErrors {
		got = append(got, e.Field)
	}
	want := []string{"feeds/ipv4.feeds[0].credential", "feeds/ipv4.feeds[0].preScript", "feeds/ipv6.feeds[0].credential", "feeds/ipv6.feeds[0].preScript", "crowdsec.lapiUrl"}
	if !slices.Equal(got, want) {
		t.Errorf("fields %q, want %q (stderr %q)", got, want, stderr)
	}
}
