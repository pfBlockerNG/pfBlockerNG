package feedcred

import (
	"reflect"
	"strings"
	"testing"
)

// Each place a catalog or custom feed sends its key in gets the value in that place's own encoding.
func TestRenderPutsEachValueInItsPlace(t *testing.T) {
	values := map[string]string{"key": "a/b?c&d e", "user": "me", "password": "p:w@d"}
	for _, tc := range []struct {
		name string
		t    Template
		want Request
	}{
		{"path", Template{URL: "https://h.example/v2/{key}/list.txt"}, Request{URL: "https://h.example/v2/a%2Fb%3Fc&d%20e/list.txt"}},
		{"query", Template{URL: "https://h.example/api?type=ip&token={key}"}, Request{URL: "https://h.example/api?type=ip&token=a%2Fb%3Fc%26d+e"}},
		{"header", Template{URL: "https://h.example/l", Headers: []Header{{"Authorization", "Bearer {key}"}, {"Accept", "text/plain"}}},
			Request{URL: "https://h.example/l", Headers: []string{"Authorization: Bearer a/b?c&d e", "Accept: text/plain"}}},
		{"basic", Template{URL: "https://h.example/l", BasicUser: "user", BasicPassword: "password"},
			Request{URL: "https://h.example/l", Username: "me", Password: "p:w@d"}},
		{"braces that name no field", Template{URL: "https://h.example/{}/{a-b}"}, Request{URL: "https://h.example/{}/{a-b}"}},
	} {
		if why := Refusal(tc.t); why != nil {
			t.Errorf("%s: refused: %s", tc.name, why.Message)
		}
		if got, missing := Render(tc.t, values); missing != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v missing %v, want %+v", tc.name, got, missing, tc.want)
		}
	}
}

// A value that itself reads as a placeholder is sent as it is: it names no other field.
func TestRenderFillsAValueOnce(t *testing.T) {
	got, missing := Render(Template{URL: "https://h.example/l", Headers: []Header{{"Key", "{a}"}}}, map[string]string{"a": "{b}", "b": "other"})
	if missing != nil || len(got.Headers) != 1 || got.Headers[0] != "Key: {b}" {
		t.Fatalf("got %+v missing %v, want the header Key: {b}", got, missing)
	}
}

// Without every value there is no request at all, and the fields are named once each, whatever place they stand in.
func TestRenderNamesTheMissingFieldsAndGivesNoRequest(t *testing.T) {
	tpl := Template{URL: "https://h.example/{z}?k={a}", BasicUser: "user", BasicPassword: "z", Headers: []Header{{"Key", "{split}"}}}
	got, missing := Render(tpl, map[string]string{"user": "me", "split": "x\r\nHost: other.example"})
	if want := []string{"a", "split", "z"}; !reflect.DeepEqual(missing, want) || !reflect.DeepEqual(got, Request{}) {
		t.Fatalf("got %+v missing %v, want no request and missing %v", got, missing, want)
	}
}

// A Basic user with a colon would reach the server cut at it, the rest of it joined to the password (RFC 7617).
func TestRenderSendsNoBasicUserWithAColon(t *testing.T) {
	values := map[string]string{"user": "service:region", "password": "p:w"}
	got, missing := Render(Template{URL: "https://h.example/l", BasicUser: "user", BasicPassword: "password"}, values)
	if !reflect.DeepEqual(missing, []string{"user"}) || !reflect.DeepEqual(got, Request{}) {
		t.Fatalf("got %+v missing %v, want no request and the user named", got, missing)
	}
}

func TestCheckRefusesWhatIsNoTemplate(t *testing.T) {
	web := "https://h.example/l"
	for name, tc := range map[string]struct {
		t   Template
		why string
	}{
		"field in the scheme":      {Template{URL: "{s}://h.example/l"}, "after the URL's host"},
		"field in the host":        {Template{URL: "https://{h}.example/l"}, "after the URL's host"},
		"field in the port":        {Template{URL: "https://h.example:{p}/l"}, "after the URL's host"},
		"field in the userinfo":    {Template{URL: "https://{u}@h.example/l"}, "after the URL's host"},
		"field in no URL":          {Template{URL: "host::module/{k}"}, "after the URL's host"},
		"header over rsync":        {Template{URL: "rsync://h.example/l", Headers: []Header{{"Key", "{k}"}}}, "http:// or https://"},
		"basic over ftp":           {Template{URL: "ftp://h.example/l", BasicUser: "u"}, "http:// or https://"},
		"basic names no field":     {Template{URL: web, BasicUser: "a b"}, "names a credential field"},
		"header name with a line":  {Template{URL: web, Headers: []Header{{"Key\r\nX", "v"}}}, "name is not valid"},
		"empty header name":        {Template{URL: web, Headers: []Header{{"", "v"}}}, "name is not valid"},
		"header value with a line": {Template{URL: web, Headers: []Header{{"Key", "v\r\nX: y"}}}, "control character"},
		"host header":              {Template{URL: web, Headers: []Header{{"hOST", "v"}}}, "set by the download itself"},
		"header twice":             {Template{URL: web, Headers: []Header{{"Key", "v"}, {"KEY", "w"}}}, "given twice"},
		"authorization and basic":  {Template{URL: web, BasicPassword: "p", Headers: []Header{{"authorization", "v"}}}, "exclude each other"},
	} {
		if why := Refusal(tc.t); why == nil || !strings.Contains(why.Message, tc.why) {
			t.Errorf("%s: got %+v, want a refusal that says %q", name, why, tc.why)
		}
	}
	for _, url := range []string{"HTTPS://h.example/{k}", "ftp://h.example/{k}/l", "rsync://h.example/{k}"} {
		if why := Refusal(Template{URL: url}); why != nil {
			t.Errorf("%s: refused: %s", url, why.Message)
		}
	}
}
