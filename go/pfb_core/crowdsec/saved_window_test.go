package crowdsec

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A pull that changes no decision writes nothing, so it does not start a new wait: a change after it is written as soon as ten
// minutes have passed since the last real write.
func TestAnUnchangedSetDoesNotHoldBackTheNextWrite(t *testing.T) {
	unknown := `{"new":[],"deleted":[{"id":99,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.99","duration":"0s","scenario":"s"}]}`
	addX := `{"new":[{"id":7,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.7","duration":"4h","scenario":"s"}],"deleted":[]}`
	h := savedHarness(t, ok(handoverBody), ok(unknown), ok(addX))
	ctx := context.Background()
	for _, after := range []time.Duration{0, 20 * time.Minute, time.Minute} { // the write, the unchanged set, the change
		h.now = h.now.Add(after)
		if err := h.d.pull(ctx); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"192.0.2.50", "198.51.100.10", "203.0.113.7"}
	if got := savedValues(t, h.cfg.DecisionsFile); !slices.Equal(got, want) {
		t.Errorf("21 minutes after the last write, a change leaves the file holding %q; want %q", got, want)
	}
}
