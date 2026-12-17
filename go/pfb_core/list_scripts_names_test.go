package main

import "testing"

// A list-script name holding a format character (a zero-width space, a bidi mark) is no name, as the package's text rule drops
// every \p{C} character: two names that render alike must never name two scripts.
func TestAListScriptNameWithAFormatCharacterIsRefused(t *testing.T) {
	r := newScriptRig(t)
	for _, name := range []string{"ip_pre_a\u200b.star", "ip_pre_\u202eb.sh"} {
		if _, err := r.call(t, "SaveListScript", `{"requestId":"s","name":"`+name+`","content":"x"}`); apiCode(err) != codeInvalidArgument {
			t.Errorf("SaveListScript %q: %v, want invalid_argument", name, err)
		}
	}
}
