package update

import (
	"encoding/base64"
	"net/url"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

const redacted = "[redacted]"

// secrets is what no line of an Update in Core's output may hold (#5010), with what stands for it: each secret of the settings, the user it goes
// with, and what a feed sends of its credential set, its URL as its template. Only known secrets: a key typed into a URL shows (#5492).
func secrets(st *settings.Store) map[string]string {
	found := map[string]string{}
	sets, _ := st.GetClear("credentials")
	var walk func(fields []settings.Field, values map[string]any)
	walk = func(fields []settings.Field, values map[string]any) {
		user := str(values, "username") + str(values, "proxyUser") + str(values, "maxmindAccount") // a projection has one of them
		for _, f := range fields {
			value := str(values, f.Name)
			switch {
			case f.Type == settings.TypeList:
				for _, item := range rows(values[f.Name]) {
					walk(f.Items, item)
				}
			case f.Name == "credentials": // of a feed: as stored, and as sent
				hide(found, value)
				user, password, _ := strings.Cut(value, ":")
				hideLogin(found, user, password)
				user, password = worklist.Credentials(value)
				hideLogin(found, user, password)
			case f.Name == "credential": // the set's values go with its projection; here, what a feed makes of them
				request, _ := worklist.Rendered(values, sets)
				hideLogin(found, request.Username, request.Password)
				if request.URL != "" {
					filledIn(found, request.URL, str(values, "url"))
				}
				for i, header := range rows(values["headers"]) {
					if i < len(request.Headers) && strings.Contains(str(header, "value"), "{") {
						_, filled, _ := strings.Cut(request.Headers[i], ": ")
						hide(found, filled)
					}
				}
			case f.Secret:
				hideLogin(found, user, value)
			}
		}
	}
	for _, p := range settings.Production().Projections {
		if values, err := st.GetClear(p.ID); err == nil {
			walk(p.Fields, values)
		}
	}
	return found
}

// hide hides texts in every form of output.HiddenForms, as a Starlark hook hides its credential sets.
func hide(found map[string]string, texts ...string) {
	for _, text := range texts {
		for _, form := range output.HiddenForms(text) {
			found[form] = redacted
		}
	}
}

// hideLogin hides a user, a password and the Basic authorization they make, which a user alone makes too: it may be a token.
func hideLogin(found map[string]string, user, password string) {
	hide(found, user, password)
	if auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + password)); len(auth) >= 8 {
		found[auth] = redacted
	}
}

// filledIn has a URL filled in from a credential set stand for its template: whole, as Go writes it, and as its server takes it, path
// and query or path alone, encoded or not. Whole, as a value under six bytes is not hidden alone.
func filledIn(found map[string]string, filled, template string) {
	add := func(form, stands string) {
		if form != "" && form != stands && strings.Contains(stands, "{") {
			found[form] = stands
		}
	}
	add(filled, template)
	u, err := url.Parse(filled)
	if err != nil {
		return
	}
	_, rest, _ := strings.Cut(template, "://")
	target := rest[strings.IndexAny(rest+"/", "/?"):] // the template's path and query: no field stands in its host
	path, _, _ := strings.Cut(target, "?")
	add(u.String(), template)
	add(u.RequestURI(), target)
	add(u.EscapedPath(), path)
	add(u.Path, path)
}
