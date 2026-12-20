package crowdsec

import (
	"testing"
	"time"
)

// A saved value expires when its last decision does, counted from the pull by the decision's own duration; a duration that does not
// parse leaves it expired, so a load drops it. Its origin is told as the SPOA tells it: hidden when it repeats the API key.
func TestASavedValueExpiresWithItsLastDecision(t *testing.T) {
	s := newBanSet(func() time.Time { return testEpoch })
	s.apply(&streamResponse{New: []decision{
		{ID: 1, Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "198.51.100.10", Duration: "1h", Scenario: "s"},
		{ID: 2, Origin: "cscli", Type: "ban", Scope: "Ip", Value: "198.51.100.10", Duration: "5h30m", Scenario: "s"},
		{ID: 3, Origin: "x-" + testKey, Type: "captcha", Scope: "Ip", Value: "192.0.2.50", Duration: "90m", Scenario: "c"},
		{ID: 4, Origin: "crowdsec", Type: "ban", Scope: "Range", Value: "203.0.113.0/24", Duration: "forever", Scenario: "s"},
	}})
	want := map[string]savedDecision{
		"198.51.100.10":  {Value: "198.51.100.10", Type: "ban", Origin: "crowdsec", Scenario: "s", Until: testEpoch.Add(5*time.Hour + 30*time.Minute).Unix()},
		"192.0.2.50":     {Value: "192.0.2.50", Type: "captcha", Origin: "(hidden)", Scenario: "c", Until: testEpoch.Add(90 * time.Minute).Unix()},
		"203.0.113.0/24": {Value: "203.0.113.0/24", Type: "ban", Origin: "crowdsec", Scenario: "s"},
	}
	got := s.saved(testKey)
	if len(got) != len(want) {
		t.Fatalf("saved = %+v; want %d values", got, len(want))
	}
	for _, d := range got {
		w := want[d.Value]
		if d.Value == "203.0.113.0/24" {
			if d.Until > testEpoch.Unix() {
				t.Errorf("a duration that does not parse saves until %d; want at most the pull's time %d", d.Until, testEpoch.Unix())
			}
			d.Until = 0
		}
		if d != w {
			t.Errorf("saved %+v; want %+v", d, w)
		}
	}
}
