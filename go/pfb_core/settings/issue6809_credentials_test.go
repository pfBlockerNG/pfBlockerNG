package settings

import (
	"fmt"
	"reflect"
	"testing"
)

// GIVEN credentials and keys pasted with white space and a line break around them WHEN Core loads, checks or saves them THEN it holds them without it,
// and with what stands inside (issue #6809).
func TestPastedCredentialsLoseTheWhiteSpaceAroundThem(t *testing.T) {
	const pasted = `"\u00a0 a b\r\n"`
	word := func(names ...string) string {
		fields := ""
		for _, name := range names {
			fields += fmt.Sprintf(`, %q: " abc\n"`, name)
		}
		return fields[2:]
	}
	feed := feedJSON(feedA, "A", aURL+`, "credential": "set", "basicUser": " user\n", "basicPassword": "token ", "headers": [{"name": " X-Key", "value": " {token} b\n"}]`)
	own := feedJSON(feedB, "B", aURL+`, "credentials": "\u00a0u:p \n"`)
	doc := func(readOnly string) string {
		return `{"feeds/dnsbl": {"feeds": [` + feed + `, ` + own + `]}, "extras": {` + word("maxmindAccount", "maxmindKey", "ipinfoToken", "ip2locationToken", "top1mToken") + `},
			"schedule": {"categoryProviders": [{"id": "x", "username": ` + pasted + `, "password": ` + pasted + `}]}` + readOnly + `}`
	}
	all := doc(`, "credentials": {"sets": [{"id": "set", "values": [{"name": "user", "value": ` + pasted + `}, {"name": "token", "value": ` + pasted + `}]}]},
		"crowdsec": {` + word("apiKey", "captchaSiteKey", "captchaSecret") + `}`)
	expect := func(t *testing.T, values map[string]map[string]any) {
		t.Helper()
		got := []any{}
		for _, f := range items(values["feeds/dnsbl"], "feeds") {
			got = append(got, f["basicUser"], f["basicPassword"], f["headers"], f["credentials"])
		}
		for _, name := range []string{"maxmindAccount", "maxmindKey", "ipinfoToken", "ip2locationToken", "top1mToken"} {
			got = append(got, values["extras"][name])
		}
		provider := items(values["schedule"], "categoryProviders")[0]
		got = append(got, provider["username"], provider["password"])
		want := []any{"user", "token", []any{map[string]any{"name": "X-Key", "value": "{token} b"}}, "", "", "", []any{}, "u:p", "abc", "abc", "abc", "abc", "abc", "a b", "a b"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
	for name, current := range map[string]string{"load": "", "check": `{}`} {
		t.Run(name, func(t *testing.T) {
			inForce := changes(t, `{}`)
			if current == "" {
				inForce = nil
			}
			errs, _, values := Check(Production(), changes(t, all), inForce)
			if errs != nil {
				t.Fatal(errs)
			}
			expect(t, values)
			got := append(texts(items(values["credentials"], "sets")[0], "values", "value"), values["crowdsec"]["apiKey"].(string),
				values["crowdsec"]["captchaSiteKey"].(string), values["crowdsec"]["captchaSecret"].(string))
			if want := []string{"a b", "a b", "abc", "abc", "abc"}; !reflect.DeepEqual(got, want) {
				t.Errorf("read-only: %q, want %q", got, want)
			}
		})
	}
	t.Run("save", func(t *testing.T) {
		st := sharedStore(t)
		if _, err := st.Save(t.Context(), changes(t, doc(""))); err != nil {
			t.Fatal(err)
		}
		values := map[string]map[string]any{}
		for _, id := range []string{"feeds/dnsbl", "extras", "schedule"} {
			v, err := st.GetClear(id)
			if err != nil {
				t.Fatal(err)
			}
			values[id] = v
		}
		expect(t, values)
	})
}
