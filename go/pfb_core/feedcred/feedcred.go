// Package feedcred joins a feed's request template with the values of its credential set (issue #4983). A template names a
// value as {field}, in its URL after the host, in a header's value, or as the Basic user and password. Only the request
// itself takes what Render answers: a log, an error or a file names the template.
package feedcred

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Header is one request header of a template.
type Header struct{ Name, Value string }

// Template is how a feed sends its credentials.
type Template struct {
	URL                      string
	BasicUser, BasicPassword string // the fields sent as Basic credentials; both empty: none
	Headers                  []Header
}

// Request is a template with its values in place.
type Request struct {
	URL, Username, Password string
	Headers                 []string // "Name: value"
}

var (
	placeholder = regexp.MustCompile(`\{[A-Za-z0-9_]+\}`)
	fieldName   = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	headerName  = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$") // RFC 9110's token
	authority   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*`)
)

// reserved are the headers the transfer itself sets or that change how it is framed or routed.
var reserved = []string{"accept-encoding", "connection", "content-length", "expect", "host", "if-modified-since", "if-none-match",
	"keep-alive", "proxy-authorization", "proxy-connection", "range", "te", "trailer", "transfer-encoding", "upgrade"}

// Check says why t is no template, or "".
func Check(t Template) string {
	host := authority.FindString(t.URL)
	web := strings.HasPrefix(strings.ToLower(host), "http://") || strings.HasPrefix(strings.ToLower(host), "https://")
	switch {
	case placeholder.MatchString(host), host == "" && placeholder.MatchString(t.URL):
		return "a credential field can stand only after the URL's host"
	case (t.BasicUser != "" || t.BasicPassword != "" || len(t.Headers) > 0) && !web:
		return "headers and Basic credentials need an http:// or https:// URL"
	case t.BasicUser != "" && !fieldName.MatchString(t.BasicUser), t.BasicPassword != "" && !fieldName.MatchString(t.BasicPassword):
		return "a Basic credential names a credential field"
	}
	var names []string
	for _, h := range t.Headers {
		name := strings.ToLower(h.Name)
		switch {
		case !headerName.MatchString(h.Name):
			return "a header's name is not valid"
		case slices.Contains(reserved, name):
			return "the header " + h.Name + " is set by the download itself"
		case slices.Contains(names, name):
			return "the header " + h.Name + " is given twice"
		case name == "authorization" && (t.BasicUser != "" || t.BasicPassword != ""):
			return "an Authorization header and Basic credentials exclude each other"
		case strings.ContainsFunc(h.Value, control):
			return "the value of the header " + h.Name + " holds a control character"
		}
		names = append(names, name)
	}
	return ""
}

func control(r rune) bool { return r < 0x20 || r == 0x7f }

// Render is t, which Check accepts, with values in place, and the fields it names that have no value, sorted: with any, or
// with a value no request can carry, there is no request.
func Render(t Template, values map[string]string) (r Request, missing []string) {
	value := func(field string) string {
		v := values[field]
		if (v == "" || strings.ContainsFunc(v, control)) && !slices.Contains(missing, field) {
			missing = append(missing, field)
		}
		return v
	}
	fill := func(s string, escape func(string) string) string {
		return placeholder.ReplaceAllStringFunc(s, func(m string) string { return escape(value(m[1 : len(m)-1])) })
	}
	path, query, hasQuery := strings.Cut(t.URL, "?")
	if r.URL = fill(path, url.PathEscape); hasQuery {
		r.URL += "?" + fill(query, url.QueryEscape)
	}
	if t.BasicUser != "" {
		if r.Username = value(t.BasicUser); strings.Contains(r.Username, ":") && !slices.Contains(missing, t.BasicUser) {
			missing = append(missing, t.BasicUser) // the server would take the first colon for the end of the user (RFC 7617)
		}
	}
	if t.BasicPassword != "" {
		r.Password = value(t.BasicPassword)
	}
	for _, h := range t.Headers {
		r.Headers = append(r.Headers, h.Name+": "+fill(h.Value, func(v string) string { return v }))
	}
	if missing != nil {
		slices.Sort(missing)
		return Request{}, missing
	}
	return r, nil
}
