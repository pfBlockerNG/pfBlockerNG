package main

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// #5120: the checks of the Users, the User Groups and the Group Policies (#1621) answer a code as every other check does.
func TestCheckSettingsAnswersACodeWithEachRefusalOfAGroupPolicy(t *testing.T) {
	const (
		user   = `{"name":"U","identifiers":[{"identifier":"192.0.2.1"}]}`
		group  = `{"id":"g","name":"G","users":[{"user":"U"}]}`
		policy = `"id":"p","name":"P","userGroups":[{"group":"g"}]`
		ads    = `,"dnsblGroups":[{"group":"Ads"}]`
	)
	clients := func(users, groups, policies string) string {
		return `{"feeds/dnsbl":{"groups":[{"name":"Ads","action":"unbound"}]},"policy/clients":{"users":[` + users + `],"userGroups":[` + groups +
			`],"policies":[` + policies + `]}}`
	}
	rules := func(members string) string { return clients(user, group, `{`+policy+`,`+members+`}`) }
	_, unserved := regexrules.Compile("a(b", false) // the decider's words, which hold those of Go's parser
	if unserved == nil {
		t.Fatal("the decider serves a(b")
	}
	detail, _ := json.Marshal(map[string]string{"detail": unserved.Error()})
	for _, tc := range []struct{ doc, field, code, params, message string }{
		{clients(`{"name":"U"}`, ``, ``), "users[0].identifiers", "identifiers_required", "", "needs at least one IP address, network or MAC address"},
		{clients(`{"name":"U","identifiers":[{"identifier":"phone.lan"}]}`, ``, ``), "users[0].identifiers[0].identifier", "invalid_identifier", "",
			"must be an IP address, a network without host bits or a MAC address, in lower case and its shortest form"},
		{clients(user+`,{"name":"V","identifiers":[{"identifier":"192.0.2.1/32"}]}`, ``, ``), "users[1].identifiers[0].identifier", "identifier_taken",
			`{"user":"U"}`, `belongs to the User "U" already`},
		{clients(user+`,{"name":"u","identifiers":[{"identifier":"192.0.2.2"}]}`, ``, ``), "users[1].name", "name_taken", "", "is used already"},
		{clients(``, `{"id":"g"}`, ``), "userGroups[0].name", "name_required", "", "is required"},
		{clients(``, group, ``), "userGroups[0].users[0].user", "unknown_user", "", "names no User"},
		{clients(``, `{"id":"g","name":"G","networks":[{"network":"192.0.2.1/24"}]}`, ``), "userGroups[0].networks[0].network", "invalid_network", "",
			"must be an IP address or a network without host bits, in lower case and its shortest form"},
		{clients(``, `{"id":"g","name":"G","networks":[{"network":"192.0.2.1"},{"network":"192.0.2.1/32"}]}`, ``), "userGroups[0].networks[1].network",
			"already_listed", "", "is in the list already"},
		{clients(``, `{"id":"g","name":"G","aliases":[{"alias":"pfB_Top_v4"}]}`, ``), "userGroups[0].aliases[0].alias", "reserved_alias", "",
			"must be an alias that pfBlockerNG does not make"},
		{clients(user, group, `{"id":"group-policy.dnsbl.baseline","name":"P","userGroups":[{"group":"g"}]`+ads+`}`), "policies[0].id", "baseline_id", "",
			"is the ID of Baseline"},
		{clients(``, ``, `{"id":"p","name":"P"`+ads+`}`), "policies[0].userGroups", "user_groups_required", "", "needs at least one User Group"},
		{clients(``, ``, `{`+policy+ads+`}`), "policies[0].userGroups[0].group", "unknown_user_group", "", "names no User Group"},
		{clients(``, `{"id":"g","name":"G"}`, `{`+policy+ads+`}`), "policies[0].userGroups[0].group", "empty_user_group", "",
			"names a User Group without members"},
		{rules(`"bypassAll":true` + ads), "policies[0].bypassAll", "bypass_all_alone", "",
			"Bypass all permits every domain: the policy can hold nothing else that decides"},
		{rules(`"bypassAll":true,"ztaMode":"enforce"`), "policies[0].bypassAll", "bypass_all_alone", "",
			"Bypass all permits every domain: the policy can hold nothing else that decides"},
		{rules(`"bypassAll":true,"ztaShared":true`), "policies[0].bypassAll", "bypass_all_alone", "",
			"Bypass all permits every domain: the policy can hold nothing else that decides"},
		{rules(`"bypassAll":true,"ztaExempt":"Cameras"`), "policies[0].bypassAll", "bypass_all_alone", "",
			"Bypass all permits every domain: the policy can hold nothing else that decides"},
		{rules(`"ztaExempt":"pfB_Top_v4"`), "policies[0].ztaExempt", "reserved_alias", "", "must be an alias that pfBlockerNG does not make"},
		{clients(user, group, `{`+policy+`}`), "policies[0].dnsblGroups", "policy_decides_nothing", "",
			"the policy decides nothing: it needs a DNSBL group, a rule, another feature that decides, or Bypass all"},
		{rules(`"regex":"on"`), "policies[0].denyRegex", "regex_required", "", "the Regex List needs at least one regular expression"},
		{rules(`"tldAllow":"on"`), "policies[0].tldAllowList", "tld_allow_tld_required", "", "TLD Allow needs at least one TLD"},
		{rules(`"top1m":"on"`), "policies[0].top1mInclusions", "top_list_tld_required", "", "TOP1M needs at least one TLD"},
		{rules(`"noAaaa":"on"`), "policies[0].noAaaaList", "no_aaaa_domain_required", "", "No AAAA needs at least one domain"},
		{rules(`"safeSearchDoh":"on"`), "policies[0].safeSearchDohList", "doh_server_required", "", "blocking DNS over HTTPS needs at least one server"},
		{rules(`"permit":[{"domain":"a.example"}],"deny":[{"domain":"a.example"}]`), "policies[0].deny[0].domain", "permitted_too", "",
			"the policy permits it too"},
		{rules(`"permit":[{"domain":"-a.example"}]`), "policies[0].permit[0].domain", "domain_not_permittable", "", "is not a domain that DNSBL can permit"},
		{rules(`"deny":[{"domain":"-a.example"}]`), "policies[0].deny[0].domain", "domain_not_blockable", "", "is not a domain that DNSBL can block"},
		{rules(`"regex":"on","denyRegex":[{"pattern":"a(b # why"}]`), "policies[0].denyRegex[0].pattern", "invalid_regex",
			string(detail), "is refused: " + unserved.Error()},
		{strings.Replace(rules(`"regex":"on","denyRegex":[{"pattern":"`+strings.Repeat("a", 201)+`"}]`), `{`, `{"dns":{"regexCap":true},`, 1),
			"policies[0].denyRegex[0].pattern", "regex_too_long", `{"max":200}`,
			`is refused: over the 200-character length cap ("Limit regex length to 200 characters")`},
		{rules(`"dnsblGroups":[{"group":"Gone"}]`), "policies[0].dnsblGroups[0].group", "dnsbl_group_in_use", `{"policy":"P","group":"Gone"}`,
			`the Group Policy "P" uses the DNSBL group "Gone", which would not exist or be disabled`},
		{`{"policy/clients":{"policyOnlyGroups":[{"group":"Gone"}]}}`, "policyOnlyGroups[0].group", "unknown_dnsbl_group", `{"group":"Gone"}`,
			`there is no DNSBL group "Gone"`},
	} {
		t.Run(tc.code, func(t *testing.T) {
			code, stdout, stderr := checkAgainst(t, `{}`, tc.doc)
			if code != 1 {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 1", code, stdout, stderr)
			}
			var got struct {
				FieldErrors json.RawMessage `json:"fieldErrors"`
			}
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatal(err)
			}
			wantOneFieldError(t, got.FieldErrors, "policy/clients."+tc.field, tc.code, tc.params, tc.message)
		})
	}
}

// #5120: so do the refusals of a save that points at what the platform does not have.
func TestASaveThePlatformCannotHoldAnswersACode(t *testing.T) {
	const (
		aliasField, scheduleField = "userGroups[0].aliases[0].alias", "policies[0].schedule"
		alias                     = `{"userGroups":[{"id":"g","name":"G","aliases":[{"alias":"Phones"}]}]}`
		schedule                  = `{"userGroups":[{"id":"g","name":"G","networks":[{"network":"192.0.2.1"}]}],"policies":[{"id":"p","name":"P",` +
			`"userGroups":[{"group":"g"}],"deny":[{"domain":"a.example"}],"schedule":"Work"}]}`
	)
	for _, tc := range []struct {
		code, values string
		aliases      platform.Aliases
		schedules    platform.Schedules

		field, params, message string
	}{
		{"platform_without_aliases", alias, platform.Aliases{}, loadedSchedules(nil), aliasField, "", "this platform has no aliases"},
		{"platform_without_schedules", schedule, loadedAliases(nil), platform.Schedules{}, scheduleField, "", "this platform has no Schedules"},
		{"missing_alias", alias, loadedAliases(consoles), loadedSchedules(nil), aliasField, `{"alias":"Phones"}`, `there is no Host or Network alias "Phones"`},
		{"missing_schedule", schedule, loadedAliases(nil), loadedSchedules(noSchedules), scheduleField, `{"schedule":"Work"}`, `there is no Schedule "Work"`},
	} {
		t.Run(tc.code, func(t *testing.T) {
			st, err := settings.Open(t.TempDir(), settings.Production())
			if err != nil {
				t.Fatal(err)
			}
			host := &pfbDNS{}
			host.held.Store(&clientSections{tc.aliases, tc.schedules})
			st.Refuse(host.refuseClients)
			h := start(t, func(o *options) { maps.Copy(o.methods, settingsMethods(st)) }, nil)
			h.post("/v1/InitializeSettings", `{"requestId":"i1","settings":{}}`)
			got := h.post("/v1/SaveSettings", `{"requestId":"s1","changes":{"policy/clients":`+tc.values+`}}`)
			wantOneFieldError(t, json.RawMessage(fieldErrorsOf(t, got)), "changes.policy/clients."+tc.field, tc.code, tc.params, tc.message)
		})
	}
}

// noSchedules is a platform that has Schedules, none of them made yet.
var noSchedules = map[string][]platform.ScheduleRange{}
