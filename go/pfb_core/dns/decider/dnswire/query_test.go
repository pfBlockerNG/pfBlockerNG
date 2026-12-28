package dnswire

import "testing"

// What DNSBL decides, and the RCODE that Unbound 1.26 gave each shape it does not (NOTIFY aside, which it refuses).
func TestParseQuerySaysWhatOnlyUnboundMayAnswer(t *testing.T) {
	opt := func(version uint32, owner string) RR {
		return RR{Name: owner, Rtype: TYPE_OPT, Rclass: 1232, TTL: version << 16}
	}
	record := RR{Name: "a.example.", Rtype: TYPE_A, Rclass: CLASS_IN, TTL: 60, Rdata: []byte{192, 0, 2, 1}}
	for _, row := range []struct {
		name       string
		flags      uint16
		qclass     uint16
		answers    []RR
		authority  []RR
		additional []RR
		want       int
	}{
		{name: "a plain query", qclass: CLASS_IN},
		{name: "class ANY", qclass: CLASS_ANY},
		{name: "an OPT of the root, EDNS version 0", qclass: CLASS_IN, additional: []RR{opt(0, ".")}},
		{name: "TC", flags: TC, qclass: CLASS_IN, want: RCODE_FORMERR},
		{name: "another opcode", flags: 5 << 11, qclass: CLASS_IN, want: RCODE_NOTIMP},
		{name: "an answer", qclass: CLASS_IN, answers: []RR{record}, want: RCODE_FORMERR},
		{name: "an authority record", qclass: CLASS_IN, authority: []RR{record}, want: RCODE_FORMERR},
		{name: "two additional records", qclass: CLASS_IN, additional: []RR{opt(0, "."), record}, want: RCODE_FORMERR},
		{name: "an additional record that is not an OPT", qclass: CLASS_IN, additional: []RR{record}, want: RCODE_FORMERR},
		{name: "an OPT not owned by the root", qclass: CLASS_IN, additional: []RR{opt(0, "example.")}, want: RCODE_FORMERR},
		{name: "an OPT of EDNS version 1", qclass: CLASS_IN, additional: []RR{opt(1, ".")}, want: RCODE_BADVERS},
		{name: "class CH", qclass: 3, want: RCODE_REFUSED},
		{name: "class HS", qclass: 4, want: RCODE_REFUSED},
		{name: "class CH and EDNS version 1", qclass: 3, additional: []RR{opt(1, ".")}, want: RCODE_BADVERS},
	} {
		wire, err := Encode(&Message{ID: 9, Flags: RD | row.flags, Questions: []Question{{"a.example.", TYPE_A, row.qclass}},
			Answers: row.answers, Authority: row.authority, Additional: row.additional})
		if err != nil {
			t.Fatal(err)
		}
		if q, got, err := ParseQuery(wire); err != nil || got != row.want || q.ID != 9 {
			t.Errorf("%s: ParseQuery = %d, %v with id %d, want %d and id 9", row.name, got, err, q.ID, row.want)
		}
	}
	for name, wire := range map[string][]byte{
		"no header": make([]byte, 11), "no question": make([]byte, 12), "two questions": {0, 9, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0},
		"a question cut short": {0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'a'},
	} {
		if q, _, err := ParseQuery(wire); err == nil || q == nil {
			t.Errorf("%s: ParseQuery = %v, %v, want a message and an error", name, q, err)
		}
	}
}
