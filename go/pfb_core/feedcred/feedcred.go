// Package feedcred joins a feed's request template with the values of its credential set (issue #4983). A template names a
// value as {field}, in its URL after the host, in a header's value, or as the Basic user and password. Only the request
// itself takes what Render answers: a log, an error or a file names the template.
package feedcred

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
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

// The reasons a template is refused: settings checks, whose codes are part of the API (package settings, reasons.go).
var (
	fieldInHost     = reason.New("credential_field_in_host", "a credential field can stand only after the URL's host")
	needsHTTP       = reason.New("credentials_need_http", "headers and Basic credentials need an http:// or https:// URL")
	basicFieldName  = reason.New("basic_field_name", "a Basic credential names a credential field")
	invalidName     = reason.New("invalid_header_name", "a header's name is not valid")
	reservedHeader  = reason.New("reserved_header", "the header %s is set by the download itself", "header")
	repeatedHeader  = reason.New("repeated_header", "the header %s is given twice", "header")
	twoCredentials  = reason.New("authorization_and_basic", "an Authorization header and Basic credentials exclude each other")
	invalidContents = reason.New("invalid_header_value", "the value of the header %s holds a control character", "header")
)

// Refusal is the reason t is no template, or nil.
func Refusal(t Template) *reason.Reason {
	host := authority.FindString(t.URL)
	web := strings.HasPrefix(strings.ToLower(host), "http://") || strings.HasPrefix(strings.ToLower(host), "https://")
	switch {
	case placeholder.MatchString(host), host == "" && placeholder.MatchString(t.URL):
		return fieldInHost.With()
	case (t.BasicUser != "" || t.BasicPassword != "" || len(t.Headers) > 0) && !web:
		return needsHTTP.With()
	case t.BasicUser != "" && !fieldName.MatchString(t.BasicUser), t.BasicPassword != "" && !fieldName.MatchString(t.BasicPassword):
		return basicFieldName.With()
	}
	var names []string
	for _, h := range t.Headers {
		name := strings.ToLower(h.Name)
		switch {
		case !headerName.MatchString(h.Name):
			return invalidName.With()
		case slices.Contains(reserved, name):
			return reservedHeader.With(h.Name)
		case slices.Contains(names, name):
			return repeatedHeader.With(h.Name)
		case name == "authorization" && (t.BasicUser != "" || t.BasicPassword != ""):
			return twoCredentials.With()
		case strings.ContainsFunc(h.Value, control):
			return invalidContents.With(h.Name)
		}
		names = append(names, name)
	}
	return nil
}

func control(r rune) bool { return r < 0x20 || r == 0x7f }

// Render is t, which Refusal has nothing against, with values in place, and the fields it names that have no value, sorted: with any, or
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
