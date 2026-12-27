package feedset

import (
	"reflect"
	"testing"
)

// GIVEN the platform's pairs THEN each feed of the settings moves from its header or its ID of before to the ID it has now, at once when it
// moved twice, and no other does.
func TestMovesGoToTheIDsOfTheSettings(t *testing.T) {
	const one, two, three = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	feeds := func(ids ...string) map[string]any {
		var list []any
		for _, id := range ids {
			list = append(list, map[string]any{"id": id})
		}
		return map[string]any{"feeds": list}
	}
	settings := map[string]map[string]any{"feeds/ipv4": feeds(two), "feeds/ipv6": feeds(two), "feeds/dnsbl": feeds(one)}
	ids := map[string][][2]string{
		"ipv4": {{"A", one}, {"Gone", three}, {one, two}, {"../A", two}},
		"ipv6": {{"A", one}, {one, two}},
		// one is back in the settings: what it has stays its own
		"dnsbl": {{"D", one}, {one, three}, {three, one}},
	}
	want := []Move{
		{Kind: "ipv4", FromID: "ipv4:A_v4", FromStem: "A_v4", ToID: "ipv4:" + two, ToStem: two},
		{Kind: "ipv4", FromID: "ipv4:" + one, FromStem: one, ToID: "ipv4:" + two, ToStem: two},
		{Kind: "ipv6", FromID: "ipv6:A_v6", FromStem: "A_v6", ToID: "ipv6:" + two, ToStem: two + "-v6"},
		{Kind: "ipv6", FromID: "ipv6:" + one, FromStem: one + "-v6", ToID: "ipv6:" + two, ToStem: two + "-v6"},
		{Kind: "dnsbl", FromID: "dnsbl:D", FromStem: "D", ToID: "dnsbl:" + one, ToStem: one},
		{Kind: "dnsbl", FromID: "dnsbl:" + three, FromStem: three, ToID: "dnsbl:" + one, ToStem: one},
	}
	if got := Moves(ids, settings); !reflect.DeepEqual(got, want) {
		t.Errorf("moves =\n %+v, want\n %+v", got, want)
	}
}
