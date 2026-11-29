package feedfetch

import "testing"

// redactURL keeps what pfb_redact_url() kept: no userinfo, no query, no fragment, in a URL or an rsync shorthand.
func TestRedactURLHidesCredentialsAndQueries(t *testing.T) {
	for raw, want := range map[string]string{
		"https://user:pw@feed.example:8443/list.txt?key=s3cret": "https://feed.example:8443/list.txt?[redacted]",
		"ftp://feed.example/list.txt":                           "ftp://feed.example/list.txt",
		"user:p@ss@mirror.example::module/list?x=1":             "mirror.example::module/list",
		"rsync://user@mirror.example/module#frag":               "rsync://mirror.example/module",
	} {
		if got := redactURL(raw); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", raw, got, want)
		}
	}
}
