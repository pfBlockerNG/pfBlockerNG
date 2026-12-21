package pfnl

import (
	"maps"
	"slices"
	"testing"
)

// Every live rule has counters: a field wrongly left out of harmless would make every rule of unknown effect, and one wrongly put in
// would hide what changes the answer. These are pf_rule_type_t's numbers.
func TestTheHarmlessFieldsNameNothing(t *testing.T) {
	want := []uint16{6, 7, 10, 14, 20, 21, 22, 25, 26, 27, 28, 29, 30, 36, 37, 49, 50, 52, 54, 55, 56, 57, 59, 60, 63, 64, 65, 66, 67,
		68, 69, 70, 71, 79, 80, 81, 86, 89, 90}
	if got := slices.Sorted(maps.Keys(harmless)); !slices.Equal(got, want) {
		t.Errorf("harmless: got %v, want %v", got, want)
	}
	var b []byte
	for _, id := range want {
		b = append(b, u32(id, 1)...)
	}
	a, err := parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := decodeRule(a); err != nil || len(r.Others) != 0 {
		t.Errorf("got %v, %v, want no field named", r.Others, err)
	}
}
