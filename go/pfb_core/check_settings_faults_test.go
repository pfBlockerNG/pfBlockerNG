package main

import (
	"strings"
	"testing"
)

// #4752: which list says it when a name cannot stand. A stored name that an added one displaces is left out, as at a load: a
// fault, not a field error. An added name of which nothing is left is refused, as by a save: a field error, not a fault too.
func TestCheckSettingsWithTheCurrentSettingsNamesAnItemInOneListOnly(t *testing.T) {
	groups := func(items string) string { return `{"feeds/ipv4":{"groups":[` + items + `]}}` }
	for _, tc := range []struct {
		name, current, candidate string
		status                   int
		field, fault             string // "": none
	}{
		{"an added name takes what a stored one becomes", groups(`{"name":"a b"}`), groups(`{"name":"a b"},{"name":"ab"}`), 0,
			"", `feeds/ipv4: the name "a b" is left out`},
		{"nothing is left of an added name", groups(`{"name":"kept"}`), groups(`{"name":"kept"},{"name":"!!!"}`), 1,
			"feeds/ipv4.groups[1].name", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := checkAgainst(t, tc.current, tc.candidate)
			if code != tc.status {
				t.Errorf("exit status %d, want %d; stdout %s, stderr %s", code, tc.status, stdout, stderr)
			}
			got := report(t, stdout)
			if tc.field == "" && len(got.FieldErrors) != 0 ||
				tc.field != "" && (len(got.FieldErrors) != 1 || got.FieldErrors[0].Field != tc.field) {
				t.Errorf("field errors %+v, want %q alone", got.FieldErrors, tc.field)
			}
			if tc.fault == "" && len(got.Faults) != 0 ||
				tc.fault != "" && (len(got.Faults) != 1 || !strings.HasPrefix(got.Faults[0], tc.fault)) {
				t.Errorf("faults %q, want %q alone", got.Faults, tc.fault)
			}
		})
	}
}
