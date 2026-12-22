package update

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

const redacted = "[redacted]"

// secrets is what no line of an Update in Core's output may hold (#5010), with what stands for it: each secret of the settings, the user it goes
// with, what a feed sends of its credential set, and what urlSecrets finds in the URL of each feed and Blacklist provider.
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
				urlSecrets(found, request.URL, str(values, "header"))
				for i, header := range rows(values["headers"]) {
					if i < len(request.Headers) && strings.Contains(str(header, "value"), "{") {
						_, filled, _ := strings.Cut(request.Headers[i], ": ")
						hide(found, filled)
					}
				}
			case f.Secret:
				hideLogin(found, user, value)
			case f.Name == "url" || f.Name == "feed":
				urlSecrets(found, value, str(values, "header"))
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

// hide hides texts, with the spaces around them and without: a line, a header and many a script take those away.
func hide(found map[string]string, texts ...string) {
	for _, text := range texts {
		for _, form := range append(output.SecretForms("", text), output.SecretForms("", strings.TrimSpace(text))...) {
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

var (
	// credentialName is the name of a query parameter that says its value is a credential.
	credentialName = regexp.MustCompile(`(?i)key|token|pass|secret|auth`)
	// rsyncSource is the host, path and query of a source that rsync takes and Go does not parse: host::module/path, or a path with %zz.
	rsyncSource = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#]*@)?([^/?#]+)|(?:[^/?#]*@)?([^/?#:]+::))([^?#]*)\??([^#]*)`)
)

// urlSecrets hides where a list service puts its key in the URL of the feed name: the user, the password, the query, the path after
// its host, and, where they can be a key, a value of the query (always where its name says so), the path alone and each folder or file of it (eight bytes or more with
// a digit and no dot). name itself stays: it tells what a line is about.
func urlSecrets(found map[string]string, raw, name string) {
	raw = strings.TrimSpace(raw) // as the download takes it
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		m := rsyncSource.FindStringSubmatch(raw)
		if m == nil {
			return
		}
		u = &url.URL{Host: m[1] + m[2], Path: m[3], RawQuery: m[4]}
	}
	password, _ := u.User.Password()
	hideLogin(found, u.User.Username(), password)
	texts := []string{u.Path, u.EscapedPath()}
	for _, path := range texts {
		if len(path) > 1 {
			found[u.Host+path] = u.Host + redacted
		}
	}
	texts = slices.DeleteFunc(texts, func(text string) bool { return !keyLike(text) })
	texts = append(texts, u.RawQuery)
	for name, values := range u.Query() {
		for _, value := range values {
			if credentialName.MatchString(name) || keyLike(value) {
				texts = append(texts, value)
			}
		}
	}
	for _, part := range strings.Split(u.Path, "/") {
		if len(part) >= 8 && strings.ContainsAny(part, "0123456789") && !strings.Contains(part, ".") {
			texts = append(texts, part)
		}
	}
	hide(found, slices.DeleteFunc(texts, func(text string) bool { return text == name })...)
}

// keyLike is whether text can be a key and is no word of Core's lines, such as pfblockerng or domain: eight bytes or more with a
// digit, or sixteen or more.
func keyLike(text string) bool {
	return len(text) >= 16 || len(text) >= 8 && strings.ContainsAny(text, "0123456789")
}
