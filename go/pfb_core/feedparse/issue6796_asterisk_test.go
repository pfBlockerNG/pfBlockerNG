package feedparse

import "testing"

// GIVEN an Adblock rule with an asterisk in a Unicode name (issue #6796) WHEN it is read THEN its labels are punycode, as without an asterisk; a label
// that has both stays as it is, for no punycode has an asterisk.
func TestAUnicodeNameWithAnAsteriskIsPunycode(t *testing.T) {
	for line, want := range map[string]string{
		"||ads*.müller.de^":             "||ads*.xn--mller-kva.de^",
		"@@||*.müller.*^$important":     "@@||*.xn--mller-kva.*^$important",
		"||ads*.müller.de|":             "||ads*.xn--mller-kva.de|",
		"||müll*.de^":                   "||müll*.de^",
		"||ads*.example.com^$important": "||ads*.example.com^$important",
	} {
		read := NewDNSBLParser(dnsblTestConfig).Line(line + "\n")
		if len(read.Rows) != 1 || !read.Rows[0].ABP || read.Rows[0].Text != want {
			t.Errorf("%s: %+v, want %s", line, read.Rows, want)
		}
	}
}

var dnsblTestConfig = DNSBLConfig{Custom: true, DNSBLIP: true, ParseMode: ParseStrict, ICANN: AnyTLD}
