package feedset

import (
	"net/url"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
)

// Rendered is the request of a feed row that names a credential set, the set's values in place, and the fields without a usable value:
// with any, or with a set that does not exist (none, not nil), there is no request.
func Rendered(row, credentialSets map[string]any) (feedcred.Request, []string) {
	values, found := setValues(credentialSets, text(row, "credential"))
	request, missing := feedcred.Render(Template(row), values)
	if !found {
		missing = []string{}
	}
	return request, missing
}

// Template is how a feed row that names a credential set sends its values.
func Template(row map[string]any) feedcred.Template {
	t := feedcred.Template{URL: text(row, "url"), BasicUser: text(row, "basicUser"), BasicPassword: text(row, "basicPassword")}
	for _, h := range list(row, "headers") {
		t.Headers = append(t.Headers, feedcred.Header{Name: text(h, "name"), Value: text(h, "value")})
	}
	return t
}

// setValues are the values of the credential set id, by field, and whether the settings hold the set.
func setValues(sets map[string]any, id string) (values map[string]string, found bool) {
	values = map[string]string{}
	for _, set := range list(sets, "sets") {
		if text(set, "id") == id {
			found = true
			for _, v := range list(set, "values") {
				values[text(v, "name")] = text(v, "value")
			}
		}
	}
	return values, found
}

// Credentials splits a URL's userinfo as cURL reads it: percent-decoded, the password after the first colon.
func Credentials(userinfo string) (string, string) {
	if userinfo == "" {
		return "", ""
	}
	if u, err := url.Parse("http://" + userinfo + "@h"); err == nil && u.User != nil {
		password, _ := u.User.Password()
		return u.User.Username(), password
	}
	user, password, _ := strings.Cut(userinfo, ":")
	return user, password
}

func text(m map[string]any, key string) string {
	value, _ := m[key].(string)
	return value
}

// number is an int field as Store.GetClear answers it: an int64.
func number(m map[string]any, key string) int {
	value, _ := m[key].(int64)
	return int(value)
}

func list(m map[string]any, key string) []map[string]any {
	values, _ := m[key].([]any)
	out := make([]map[string]any, 0, len(values))
	for _, value := range values {
		if row, ok := value.(map[string]any); ok {
			out = append(out, row)
		}
	}
	return out
}
