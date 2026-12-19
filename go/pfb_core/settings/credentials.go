package settings

import (
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
)

const credentialField = `^[A-Za-z0-9_]+$` // feedcred's {field}

// credentialsProjection is settings/credentials: the credential sets feeds name (issue #4983), each a list of values by field. It is
// read-only: the Outpost stores them, on this node only, and a read through the API shows a value as its presence.
// tests/core/fixtures/settings_credentials_parity.json is the parity fixture.
func credentialsProjection() Projection {
	return Projection{ID: "credentials", ReadOnly: true, Fields: []Field{
		{Name: "sets", Type: TypeList, Default: []any{}, Key: "id", Items: []Field{
			{Name: "id", Type: TypeString, Default: "", Pattern: `^[A-Za-z0-9_-]{1,64}$`},
			{Name: "values", Type: TypeList, Default: []any{}, Key: "name", Items: []Field{
				{Name: "name", Type: TypeString, Default: "", Pattern: credentialField},
				{Name: "value", Type: TypeString, Default: "", Pattern: `^[^\x00-\x1f\x7f]*$`, Secret: true},
			}},
		}},
	}}
}

// credentialFields are a feed's fields that use a credential set: its id, the fields sent as Basic credentials and the request
// headers. With a set, {field} in the url or a header's value stands for the set's value (feedcred).
func credentialFields() []Field {
	return []Field{
		{Name: "credential", Type: TypeString, Default: "", Pattern: `^[A-Za-z0-9_-]{0,64}$`},
		{Name: "basicUser", Type: TypeString, Default: ""},
		{Name: "basicPassword", Type: TypeString, Default: ""},
		{Name: "headers", Type: TypeList, Default: []any{}, Key: "name", Items: []Field{
			{Name: "name", Type: TypeString, Default: ""},
			{Name: "value", Type: TypeString, Default: ""},
		}},
	}
}

// checkCredential says why a feed cannot use a credential set as it asks to, or "".
func checkCredential(item map[string]any) string {
	t := feedcred.Template{URL: item["url"].(string), BasicUser: item["basicUser"].(string), BasicPassword: item["basicPassword"].(string)}
	for _, h := range item["headers"].([]any) {
		h := h.(map[string]any)
		t.Headers = append(t.Headers, feedcred.Header{Name: h["name"].(string), Value: h["value"].(string)})
	}
	switch {
	case item["credential"] == "" && (t.BasicUser != "" || t.BasicPassword != "" || t.Headers != nil):
		return "headers and Basic credentials need a credential set"
	case item["credential"] == "":
		return ""
	case item["credentials"] != "":
		return "a feed has a credential set or credentials of its own, not both"
	case slices.Contains([]any{"geoip", "asn", "whois"}, item["format"]):
		return "a feed of this format takes no credential set"
	}
	return feedcred.Check(t)
}
