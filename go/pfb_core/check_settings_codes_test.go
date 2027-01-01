package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// decoded is the JSON text s as Go values, so that two texts compare by what they say.
func decoded(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("%v: %s", err, s)
	}
	return v
}

// wantOneFieldError checks that list, a fieldErrors array, holds exactly one entry: these four members and no other, params
// left out when empty.
func wantOneFieldError(t *testing.T, list json.RawMessage, field, code, params, message string) {
	t.Helper()
	want := map[string]any{"field": field, "code": code, "message": message}
	if params != "" {
		want["params"] = decoded(t, params)
	}
	if got := decoded(t, string(list)); !reflect.DeepEqual(got, []any{want}) {
		t.Errorf("field errors %s\nwant exactly one: %v", list, want)
	}
}

// ipv4Feed is a document with one IPv4 group, whose only feed has the given members.
func ipv4Feed(members string) string {
	return `{"feeds/ipv4":{"feeds":[` + feedJSON("h", members) + `],"groups":[{"name":"g","entries":[` + entryJSON("h") + `]}]}}`
}

// #5120: a platform that shows its own texts looks each refusal up by its code and fills in the params, so each check has one
// code, what varies in its sentence is a param, and the English message stays as it was.
func TestCheckSettingsAnswersACodeWithEachRefusal(t *testing.T) {
	const feed = "feeds/ipv4.feeds[0]."
	_, unserved := regexrules.Compile("a(b", false) // the decider's words, which hold those of Go's parser
	if unserved == nil {
		t.Fatal("the decider serves a(b")
	}
	detail, _ := json.Marshal(map[string]any{"line": 1, "detail": unserved.Error()})
	const typedText = "feeds/dnsbl.feeds[0].text"
	typedRegex := func(line string) string {
		return `{"dns":{"regexCap":true},"feeds/dnsbl":{"feeds":[{"id":"00000000-0000-4000-8000-000000000001","name":"Own","typed":true,"content":"regex","text":"` + line + `"}]}}`
	}
	source := func(more string) string {
		return `{"feeds/dnsbl":{"feeds":[{"id":"00000000-0000-4000-8000-000000000001","name":"Own",` + more + `}],"groups":[{"name":"g","entries":[{"ref":"00000000-0000-4000-8000-000000000001","action":"noaaaa"}]}]}}`
	}
	for _, tc := range []struct{ current, doc, field, code, params, message string }{
		{"", `{"nosuch":{}}`, "nosuch", "unknown_projection", "", "no such projection"},
		{"", `{"dns":{"nosuch":1}}`, "dns.nosuch", "unknown_field", "", "no such field"},
		{"", `{"dns":{"groupPolicyBypassList":1}}`, "dns.groupPolicyBypassList", "not_a_list", "", "must be a list"},
		{"", `{"dns":{"groupPolicyBypassList":[1]}}`, "dns.groupPolicyBypassList[0]", "not_an_object", "", "must be an object"},
		{"", `{"feeds/ipv4":{"groups":[{"action":"Disabled"}]}}`, "feeds/ipv4.groups[0].name", "required", "", "required"},
		{"", `{"feeds/ipv4":{"groups":[{"name":"a"},{"name":"a"}]}}`, "feeds/ipv4.groups[1].name", "duplicate_key", "",
			"repeats an earlier item's"},
		{"", `{"dns":{"control":1}}`, "dns.control", "not_a_boolean", "", "must be true or false"},
		{"", `{"dns":{"decisionCacheMax":1.5}}`, "dns.decisionCacheMax", "not_an_integer", "", "must be a whole number"},
		{"", `{"ingest":{"skipFeedLimit":-1}}`, "ingest.skipFeedLimit", "below_minimum", `{"min":0}`, "must be at least 0"},
		{"", `{"ingest":{"skipFeedLimit":7}}`, "ingest.skipFeedLimit", "above_maximum", `{"max":6}`, "must be at most 6"},
		{"", `{"dns":{"idnMode":1}}`, "dns.idnMode", "not_a_string", "", "must be a string"},
		{"", `{"dns":{"idnMode":"all"}}`, "dns.idnMode", "not_allowed", `{"allowed":["off","confusable","on"]}`,
			"must be one of [off confusable on]"},
		{"", `{"hooks":{"rows":[{"id":"x"}]}}`, "hooks.rows[0].id", "pattern_mismatch", `{"pattern":"^(?:0|[1-9][0-9]*)$"}`,
			"must match ^(?:0|[1-9][0-9]*)$"},
		{"", `{"schedule":{"categoryProviders":[{"id":"0"}]}}`, "schedule.categoryProviders[0].id", "reserved_value", `{"value":"0"}`,
			`"0" is reserved`},
		{"", source(`"url":"https://a.example/l"`), "feeds/dnsbl.groups[0].entries[0].action", "no_aaaa_source", "",
			"only a Custom List of domains or TLDs can have the action No AAAA"},
		{"{}", source(`"typed":true,"text":"||a.example^"`), "feeds/dnsbl.feeds[0].text", "no_aaaa_line", `{"line":1,"value":"||a.example^"}`,
			`line 1 is not one domain, which is all that a Custom List with the action No AAAA takes: "||a.example^"`},
		{"", `{"dns":{"groupPolicyBypassList":[{"cidr":"x"}]}}`, "dns.groupPolicyBypassList[0].cidr", "invalid_address_or_cidr", "",
			"must be an IP address or a CIDR"},
		{"", `{"ingest":{"feedHostAllowlist":[{"cidr":"x"}]}}`, "ingest.feedHostAllowlist[0].cidr", "invalid_address_or_cidr", "",
			"must be an IP address or a CIDR"},
		{"", `{"ingest":{"selfAddresses":[{"address":"x"}]}}`, "ingest.selfAddresses[0].address", "invalid_address", "",
			"must be an IP address without a zone"},
		{"", `{"ingest":{"selfAddresses":[{"address":"::"}]}}`, "ingest.selfAddresses[0].address", "not_a_box_address", "",
			"must be an address of the box: not unspecified, link-local or IPv4-mapped"},
		{"", `{"ingest":{"proxyUrl":"ftp://x"}}`, "ingest.proxyUrl", "invalid_proxy_url", "",
			"must use http, https, socks5 or socks5h with a port from 1 to 65535 and no credentials, path or query"},
		{"{}", `{"feeds/ipv6":{"feeds":[{"id":"11111111-1111-4111-8111-111111111111","name":"a","typed":true,"text":"2a00::/31"}],` +
			`"groups":[{"name":"g","action":"Exempt","entries":[{"ref":"11111111-1111-4111-8111-111111111111"}]}]}}`,
			"feeds/ipv6.feeds[0].text", "typed_exempt_size", `{"line":1,"max":128,"min":32,"value":"2a00::/31"}`,
			`line 1 is outside the size that an Exempt group takes, a prefix length from 32 to 128: "2a00::/31"`},
		{"", `{"hooks":{"rows":[{"id":"0","when":"pre","script":"hook_post_a.sh"}]}}`, "hooks.rows[0].script", "hook_script_name", "",
			"must be named for the row's fire point: hook_<when>_"},
		{"", `{"feeds/geoip":{"groups":[]}}`, "feeds/geoip.groups", "continents_incomplete", `{"count":9}`,
			"must hold each of the 9 continents once"},
		{"", `{"schedule":{"minute":7}}`, "schedule.minute", "not_a_quarter_hour", "", "must be 0, 15, 30 or 45"},
		{"", ipv4Feed(`"url":"https://a.example/l","bindAddress":"x"`), feed + "bindAddress", "invalid_bind_address", "",
			"must be an IP address or empty"},
		{"", ipv4Feed(`"url":"https://a.example/l","bindAddressV6":"192.0.2.1"`), feed + "bindAddressV6", "invalid_bind_address_family", "",
			"must be an IPv6 address or empty"},
		{"", ipv4Feed(`"url":"https://a.example/l","bindAddressV6":"::ffff:192.0.2.1"`), feed + "bindAddressV6", "invalid_bind_address_family", "",
			"must be an IPv6 address or empty"},
		{"", ipv4Feed(`"url":"https://a.example/l","bindAddressV6":"fe80::1%em0"`), feed + "bindAddressV6", "invalid_bind_address_family", "",
			"must be an IPv6 address or empty"},
		{"", ipv4Feed(`"url":"https://a.example/l","bindAddressV6":"x"`), feed + "bindAddressV6", "invalid_bind_address_family", "",
			"must be an IPv6 address or empty"},
		{`{}`, `{"feeds/ipv4":{"groups":[{"name":"Top"}]}}`, "feeds/ipv4.groups[0].name", "reserved_group_name", `{"name":"Top"}`,
			`"Top" is reserved: pfBlockerNG uses the name pfB_Top for an alias or a rule of its own`},
		{"", ipv4Feed(`"url":"host::module","credentials":"u:p"`), feed + "credentials", "credentials_need_scheme", "", "need a scheme:// url"},
		{"", ipv4Feed(`"url":"https://u:hunter2@a.example/l"`), feed + "url", "credentials_in_url", "",
			"holds credentials: put them in credentials"},
		{"", ipv4Feed(`"url":"/root/l"`), feed + "url", "local_path", "", "a local file is a file:// url"},
		{"", ipv4Feed(`"url":""`), feed + "url", "url_required", "", "required unless the feed is disabled"},
		{"", ipv4Feed(`"url":"https://a.example/_API_KEY_/l"`), feed + "url", "api_key_placeholder", "",
			"holds the _API_KEY_ placeholder: add the API key or disable the feed"},
		{"", ipv4Feed(`"url":"https://a.example/l","basicUser":"u"`), feed + "credential", "credential_set_missing", "",
			"headers and Basic credentials need a credential set"},
		{"", ipv4Feed(`"url":"https://a.example/l","credential":"c","credentials":"u:p"`), feed + "credential", "credential_set_and_own", "",
			"a feed has a credential set or credentials of its own, not both"},
		{"", ipv4Feed(`"url":"https://a.example/l","credential":"c","format":"rsync"`), feed + "credential", "credential_set_format", "",
			"a feed of this format takes no credential set"},
		{"", ipv4Feed(`"url":"https://{k}.example/l","credential":"c"`), feed + "credential", "credential_field_in_host", "",
			"a credential field can stand only after the URL's host"},
		{"", ipv4Feed(`"url":"ftp://a.example/l","credential":"c","basicUser":"u"`), feed + "credential", "credentials_need_http", "",
			"headers and Basic credentials need an http:// or https:// URL"},
		{"", ipv4Feed(`"url":"https://a.example/l","credential":"c","basicUser":"a b"`), feed + "credential", "basic_field_name", "",
			"a Basic credential names a credential field"},
		{"", ipv4Feed(`"url":"https://a.example/l","credential":"c","headers":[{"name":"a b","value":"v"}]`), feed + "credential",
			"invalid_header_name", "", "a header's name is not valid"},
		{"", ipv4Feed(`"url":"https://a.example/l","credential":"c","headers":[{"name":"Host","value":"v"}]`), feed + "credential",
			"reserved_header", `{"header":"Host"}`, "the header Host is set by the download itself"},
		{"", ipv4Feed(`"url":"https://a.example/l","credential":"c","headers":[{"name":"K","value":"v"},{"name":"k","value":"v"}]`),
			feed + "credential", "repeated_header", `{"header":"k"}`, "the header k is given twice"},
		{"", ipv4Feed(`"url":"https://a.example/l","credential":"c","basicUser":"u","headers":[{"name":"Authorization","value":"v"}]`),
			feed + "credential", "authorization_and_basic", "", "an Authorization header and Basic credentials exclude each other"},
		{"", ipv4Feed(`"url":"https://a.example/l","credential":"c","headers":[{"name":"K","value":"hunter2\u0001"}]`), feed + "credential",
			"invalid_header_value", `{"header":"K"}`, "the value of the header K holds a control character"},
		{`{}`, typedRegex("a(b # why"), typedText, "typed_regex", string(detail),
			"line 1 is no regular expression that DNSBL can use: " + unserved.Error()},
		{`{}`, typedRegex(strings.Repeat("a", 201)), typedText, "typed_regex_too_long", `{"line":1,"max":200}`,
			`line 1 is over the 200-character length cap ("Limit Regex Length to 200 Characters")`},
	} {
		t.Run(tc.code, func(t *testing.T) {
			var code int
			var stdout, stderr string
			if tc.current == "" {
				code, stdout, stderr = runCheckSettings(t, []string{"--check-settings"}, tc.doc)
			} else {
				code, stdout, stderr = checkAgainst(t, tc.current, tc.doc)
			}
			if code != 1 {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 1", code, stdout, stderr)
			}
			var got struct {
				FieldErrors json.RawMessage `json:"fieldErrors"`
			}
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatal(err)
			}
			wantOneFieldError(t, got.FieldErrors, tc.field, tc.code, tc.params, tc.message)
			if strings.Contains(stdout, "hunter2") {
				t.Errorf("the report holds a credential: %s", stdout)
			}
		})
	}
}

// #5120: a secret that its own field refuses is named by neither the message nor the params, as before.
func TestCheckSettingsNamesNoRefusedSecret(t *testing.T) {
	for _, tc := range []struct{ doc, field string }{
		{ipv4Feed(`"url":"https://a.example/l","credentials":"hunter2<"`), "feeds/ipv4.feeds[0].credentials"},
		{`{"schedule":{"categoryProviders":[{"id":"p","password":"hunter2\u0001"}]}}`, "schedule.categoryProviders[0].password"},
		{`{"credentials":{"sets":[{"id":"c","values":[{"name":"k","value":"hunter2\u0001"}]}]}}`, "credentials.sets[0].values[0].value"},
	} {
		code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, tc.doc)
		if code != 1 || strings.Contains(stdout+stderr, "hunter2") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 1 and no secret", tc.doc, code, stdout, stderr)
		}
		errs := report(t, stdout).FieldErrors
		if len(errs) != 1 || errs[0].Field != tc.field || errs[0].Code != "pattern_mismatch" || len(errs[0].Params) != 1 || errs[0].Params["pattern"] == nil {
			t.Errorf("%s: field errors %+v, want one, %s with the pattern alone", tc.doc, errs, tc.field)
		}
	}
}

// #5120: the faults stay the sentences they are, and faultCodes holds each one's code and params, in the same order.
func TestCheckSettingsAnswersACodeWithEachFault(t *testing.T) {
	code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, `{"feeds/ipv4":{"groups":[{"name":"!!!"},{"name":"ab"},{"name":"a b"}]}}`)
	if code != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q; want 0", code, stdout, stderr)
	}
	got := decoded(t, stdout).(map[string]any)
	if want := decoded(t, `[
		"feeds/ipv4: the name \"!!!\" is left out: nothing is left of it once the characters that are no letter, digit or underscore are removed",
		"feeds/ipv4: the name \"a b\" is left out: it becomes \"ab\", which another one holds"]`); !reflect.DeepEqual(got["faults"], want) {
		t.Errorf("faults %v\nwant   %v", got["faults"], want)
	}
	if want := decoded(t, `[
		{"code":"left_out_empty","params":{"projection":"feeds/ipv4","field":"name","value":"!!!"}},
		{"code":"left_out_taken","params":{"projection":"feeds/ipv4","field":"name","value":"a b","becomes":"ab"}}
		]`); !reflect.DeepEqual(got["faultCodes"], want) {
		t.Errorf("faultCodes %v\nwant       %v", got["faultCodes"], want)
	}
}

// #5120: the API's settings methods answer the codes too, for the check they share with --check-settings and for the refusals
// only they have.
func TestTheSettingsMethodsAnswerACodeWithEachRefusal(t *testing.T) {
	h := startSettings(t)
	h.post("/v1/InitializeSettings", `{"requestId":"i1","settings":{}}`)
	for _, tc := range []struct{ method, params, field, code, codeParams, message string }{
		{"InitializeSettings", `{"requestId":"i2","settings":{"dns":{"decisionCacheMax":1}}}`, "", "", "", ""}, // a conflict, which has no field
		{"ValidateSettings", `{"changes":{"dns":{"decisionCacheMax":1}}}`, "changes.dns.decisionCacheMax", "below_minimum", `{"min":1000}`,
			"must be at least 1000"},
		{"SaveSettings", `{"requestId":"s1","changes":{"dns":{"decisionCacheMax":1}}}`, "changes.dns.decisionCacheMax",
			"below_minimum", `{"min":1000}`, "must be at least 1000"},
		{"SaveSettings", `{"requestId":"s2","changes":{"nosuch":{}}}`, "changes.nosuch", "unknown_projection", "",
			"no such projection"},
		{"SaveSettings", `{"requestId":"s3","changes":{"ingest":{}}}`, "changes.ingest", "read_only_projection", "",
			"is read-only: Core reads it from the platform and does not change it"},
		{"GetSettings", `{"projectionIds":["dns","nosuch"]}`, "projectionIds[1]", "unknown_projection", "", "no such projection"},
	} {
		got := h.post("/v1/"+tc.method, tc.params)
		if tc.code == "" {
			wantError(t, got, http.StatusConflict, codeConflict)
			continue
		}
		wantOneFieldError(t, json.RawMessage(fieldErrorsOf(t, got)), tc.field, tc.code, tc.codeParams, tc.message)
	}

	h = startSettings(t)
	got := h.post("/v1/InitializeSettings", `{"requestId":"i1","settings":{"dns":{"decisionCacheMax":1}}}`)
	wantOneFieldError(t, json.RawMessage(fieldErrorsOf(t, got)), "settings.dns.decisionCacheMax", "below_minimum", `{"min":1000}`, "must be at least 1000")
}

// #5120: a refusal by the platform's adapter has no code of its own: each has one generic code, with the adapter's text as it is.
func TestAnAdaptersRefusalAnswersOneGenericCode(t *testing.T) {
	for _, tc := range []struct{ name, reply, field, message string }{
		{"a field", `{"version":1,"error":{"code":"invalid_argument","message":"bad","fieldErrors":[{"field":"dns.idnMode","message":"too big"}]}}`,
			"changes.dns.idnMode", "too big"},
		{"no field", `{"version":1,"error":{"code":"invalid_argument","message":"bad"}}`, "changes.settings", "bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAdapter(t, readReply(t, 5, nil))
			c := startCore(t, scratchDir(t), "--settings-backend-cmd", f.path)
			f.writeReply(tc.reply)
			got := c.post("SaveSettings", `{"requestId":"s1","changes":{"dns":{"control":true}}}`)
			wantOneFieldError(t, json.RawMessage(fieldErrorsOf(t, got)), tc.field, "platform_refused", `{"detail":"`+tc.message+`"}`, tc.message)
		})
	}
}
