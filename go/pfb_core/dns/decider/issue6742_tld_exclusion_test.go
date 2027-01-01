package decider

import "testing"

// Scenario (issue #6742): the exclusions of Baseline and of a Group Policy, with Wildcard Blocking on and off
// GIVEN Adblock rules for an excluded domain, for one whose TLD alone is excluded and for one that is not, and a plain entry
// WHEN each name and a name below it is asked
// THEN the excluded domain blocks its own name alone, the other Adblock rules block below too, and the plain entry does only with the switch on.
func TestTheTLDExclusionsNarrowAdblockRulesWhateverTheSwitchSays(t *testing.T) {
	rows := []string{"||excluded.com^", "||tld.net^", "||wide.com^", "plain.com"}
	exclusions := []string{"excluded.com", "net"}
	for _, wildcard := range []bool{false, true} {
		b := baseline(rows...)
		b.set.PSL = []byte(bldAuthority([]string{"com", "net"}))
		b.dns["tldWildcard"], b.set.TLDWildcard, b.set.TLDExclusions = wildcard, wildcard, exclusions
		f := b.with(kid, layer("p.kid", rows, func(l *Layer) {
			l.Set.PSL = b.set.PSL
			l.DNS["tldWildcard"], l.Set.TLDWildcard, l.Set.TLDExclusions = wildcard, wildcard, exclusions
		})).open(t)
		below := map[bool]string{false: real, true: "block"}[wildcard]
		for _, client := range []string{other, kid} {
			for name, want := range map[string]string{"excluded.com": "block", "sub.excluded.com": real, "tld.net": "block", "sub.tld.net": "block",
				"wide.com": "block", "sub.wide.com": "block", "plain.com": "block", "sub.plain.com": below} {
				if got := asks(t, f, client, name, RR_TYPE_A); got != want {
					t.Errorf("Wildcard Blocking %v: %s asks %s = %s, want %s", wildcard, client, name, got, want)
				}
			}
		}
	}
}
