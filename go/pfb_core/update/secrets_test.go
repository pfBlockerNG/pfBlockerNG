package update

import (
	"slices"
	"testing"
)

// What urlSecrets takes of a URL: where a list service puts its key, in each form, and nothing of the host.
func TestURLSecrets(t *testing.T) {
	for _, tc := range []struct {
		url        string
		hide, keep []string
	}{
		{"ftp://someuser:pass%20word@h.example/a", []string{"someuser", "pass word", "pass%20word", "c29tZXVzZXI6cGFzcyB3b3Jk"}, []string{"h.example", "/a"}},
		{"https://h.example/1234567890123456/reputation/list.txt.gz?key=to%2Fken99", []string{"1234567890123456",
			"/1234567890123456/reputation/list.txt.gz", "to/ken99", "to%2Fken99", "key=to%2Fken99"}, []string{"reputation", "list.txt.gz"}},
		{"file:///var/db/secret99", nil, []string{"secret99", "/var/db/secret99"}},
	} {
		got := urlSecrets(tc.url)
		for _, text := range tc.hide {
			if !slices.Contains(got, text) {
				t.Errorf("%s: %q is not hidden: %q", tc.url, text, got)
			}
		}
		for _, text := range tc.keep {
			if slices.Contains(got, text) {
				t.Errorf("%s: %q is hidden", tc.url, text)
			}
		}
	}
}
