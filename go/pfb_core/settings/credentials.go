package settings

import (
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// credentialsProjection is settings/credentials: the credential sets feeds name (issue #4983), each a list of values by field. It is
// read-only: the Outpost stores them, on this node only, and a read through the API shows a value as its presence.
// tests/core/fixtures/settings_credentials_parity.json is the parity fixture.
func credentialsProjection() Projection {
	return Projection{ID: "credentials", ReadOnly: true, Fields: []Field{
		{Name: "sets", Type: TypeList, Default: []any{}, Key: "id", Items: []Field{
			{Name: "id", Type: TypeString, Default: "", Pattern: `^[A-Za-z0-9_-]{1,64}$`},
			{Name: "values", Type: TypeList, Default: []any{}, Key: "name", Items: []Field{
				{Name: "name", Type: TypeString, Default: "", Pattern: word}, // feedcred's {field}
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

// formatsWithoutSet are the formats of a feed whose source is no address that a credential set, or the feeds catalog, can give: rsync's is
// an argument any user can list.
var formatsWithoutSet = []any{"geoip", "asn", "whois", "rsync"}

// credentialTemplate is how a feed sends the values of its credential set.
func credentialTemplate(item map[string]any) feedcred.Template {
	t := feedcred.Template{URL: item["url"].(string), BasicUser: item["basicUser"].(string), BasicPassword: item["basicPassword"].(string)}
	for _, h := range item["headers"].([]any) {
		h := h.(map[string]any)
		t.Headers = append(t.Headers, feedcred.Header{Name: h["name"].(string), Value: h["value"].(string)})
	}
	return t
}

// checkCredential says why a feed cannot use a credential set as it asks to, or nil.
func checkCredential(item map[string]any) *reason.Reason {
	t := credentialTemplate(item)
	switch {
	case item["credential"] == "":
		if t.BasicUser != "" || t.BasicPassword != "" || t.Headers != nil {
			return credentialSetMissing.With()
		}
		return nil
	case item["credentials"] != "":
		return credentialSetAndOwn.With()
	case slices.Contains(formatsWithoutSet, item["format"]):
		return credentialSetFormat.With()
	}
	return feedcred.Check(t)
}
