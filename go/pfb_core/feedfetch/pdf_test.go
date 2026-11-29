package feedfetch_test

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Scenario: libmagic calls a body that opens with "%PDF-" application/pdf, whatever follows, and the allow-list names no
// such type, so the former PHP pfb_download() refused a PDF served as a feed or inside a gzip, bzip2 or zip (#808), even
// one with no NUL byte. GIVEN such a head WHEN it is classified THEN it is application/pdf, never text.
func TestClassifyCallsABodyOpeningWithThePdfMagicAPdf(t *testing.T) {
	for _, head := range []string{"%PDF-1.4\n", "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n"} {
		if got := feedfetch.Classify([]byte(head)); got != "application/pdf" {
			t.Errorf("Classify(%q) = %q, want application/pdf", head, got)
		}
	}
	if got := feedfetch.Classify([]byte("PDF-1.4 is no magic\n")); got != "text/plain" {
		t.Errorf("a text that only names PDF = %q, want text/plain", got)
	}
}
