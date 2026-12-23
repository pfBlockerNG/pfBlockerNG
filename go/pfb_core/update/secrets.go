package update

import (
	"encoding/base64"
	"maps"
	"net/url"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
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
				filledIn(found, request.URL, str(values, "url"))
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

// filledIn has a URL filled in from a credential set stand for its template, as sent, as Go writes it and without its query, from its
// host on, which an IDN host also stands for in its ASCII form: a server that redirects to https names it so. Never a path alone: a value under six bytes is not hidden alone, and a path is also text of
// Core's own. A template without a field, no URL, or a local file's, fills in nothing.
func filledIn(found map[string]string, filled, template string) {
	filled, template = strings.TrimSpace(filled), strings.TrimSpace(template) // as the download takes them
	if filled == "" || !strings.Contains(template, "{") || strings.HasPrefix(fromHost(filled), "/") {
		return
	}
	whole := fromHost(template)
	path, _, _ := strings.Cut(whole, "?")
	path, _, _ = strings.Cut(path, "#") // a fragment is never sent
	keys := map[string]string{fromHost(filled): whole}
	if u, err := url.Parse(filled); err == nil {
		keys[fromHost(u.String())] = whole
		if sent, _, cut := strings.Cut(whole, "#"); cut && strings.Contains(sent, "{") { // as the download sends it
			u := *u
			u.Fragment, u.RawFragment = "", ""
			keys[fromHost(u.String())] = sent
		}
		if strings.Contains(path, "{") { // a server may name it without its query, its path decoded or not
			keys[u.Host+u.EscapedPath()], keys[u.Host+u.Path] = path, path
		}
		if ascii, ok := feedparse.IDNToASCII(u.Hostname()); ok && ascii != u.Hostname() { // the host the download dials
			for key, template := range maps.Clone(keys) {
				if rest, ok := strings.CutPrefix(key, u.Hostname()); ok {
					keys[ascii+rest] = template
				}
			}
		}
	}
	maps.Copy(found, keys)
}

// fromHost is a URL without its scheme.
func fromHost(raw string) string {
	if _, rest, ok := strings.Cut(raw, "://"); ok {
		return rest
	}
	return raw
}
