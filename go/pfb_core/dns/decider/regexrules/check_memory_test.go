package regexrules

import "testing"

// Measure records the pattern's length: the RAM gate's charge counts the pattern text twice.
func TestMeasureRecordsThePatternLength(t *testing.T) {
	p, err := Measure(`^ads\.example$`, false)
	if err != nil || p.PatternLen != len(`^ads\.example$`) {
		t.Errorf("Measure = %+v, %v; want PatternLen %d", p, err, len(`^ads\.example$`))
	}
}
