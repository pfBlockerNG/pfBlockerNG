package fwsim

import "testing"

// Values that the model does not have are refused; an empty condition is no condition.
func TestValuesThatAreNot(t *testing.T) {
	for name, rs := range map[string]*Ruleset{
		"a default that is not an action": {Ingress: []List{{Default: 4}}},
		"a rule's action that is not":     {Ingress: []List{{Default: Drop, Rules: []Rule{{ID: "r", Action: 4}}}}},
	} {
		_, env := filter()
		if got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443")); err == nil {
			t.Errorf("%s: no error, but:\n%s", name, show(got))
		}
	}
	rs, env := filter(Rule{ID: "r", Action: Drop, Match: Match{Out: []Names{}}})
	check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), "ingress filter drop r\nblocked: 10.0.0.20 > 9.9.9.9#443")
}
