package update

import (
	"net/url"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// secrets is what no line of Core's output may hold (#5010): each secret of the settings, the user it goes with, and what
// urlSecrets finds in the URL of each feed and Blacklist provider.
func secrets(st *settings.Store) []string {
	var found []string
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
			case f.Secret && value != "":
				found = append(found, feedfetch.SecretForms(user, value)...)
				found = append(found, feedfetch.SecretForms("", user)...)
				if f.Name == "credentials" { // user:password, of a feed
					found = append(found, urlSecrets("http://"+value+"@h")...)
				}
			case f.Name == "url" || f.Name == "feed":
				// a feed may be named for a part of its URL, and its name tells what a line is about
				found = append(found, slices.DeleteFunc(urlSecrets(value), func(s string) bool { return s == str(values, "header") })...)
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

// urlSecrets is where a list service puts its key in a URL: the user, the password, the query and its values, and the path, whole and
// each folder or file of it that looks like a key (eight bytes or more with a digit and no dot).
func urlSecrets(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	password, _ := u.User.Password()
	found := append(feedfetch.SecretForms(u.User.Username(), password), feedfetch.SecretForms("", u.User.Username())...)
	texts := []string{u.Path, u.EscapedPath(), u.RawQuery}
	for _, values := range u.Query() {
		texts = append(texts, values...)
	}
	for _, name := range strings.Split(u.Path, "/") {
		if len(name) >= 8 && strings.ContainsAny(name, "0123456789") && !strings.Contains(name, ".") {
			texts = append(texts, name)
		}
	}
	for _, text := range texts {
		found = append(found, feedfetch.SecretForms("", text)...)
	}
	return found
}
