package settings

import "testing"

// The strip is PHP's preg_replace('/\W/', ”, $s) without the u flag: every byte that is not an ASCII letter, digit or
// underscore goes, a letter outside ASCII and a byte that is no UTF-8 included, as the PHP update pass stripped config.xml.
func TestStripWordKeepsOnlyASCIILettersDigitsAndUnderscore(t *testing.T) {
	for in, want := range map[string]string{
		"Résumé-1":    "Rsum1",
		"ünï_cødé 2":  "n_cd2",
		"Aa_9":        "Aa_9",
		"日本\xff\xfeX": "X",
		"٣٤":          "", // Arabic-Indic digits are no ASCII digits
	} {
		if got := stripWord(in); got != want {
			t.Errorf("stripWord(%q) = %q, want %q", in, got, want)
		}
	}
}
