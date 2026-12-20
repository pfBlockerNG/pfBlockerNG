package crowdsec

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// A set of many values saved again unchanged gives the same bytes, so a delta that changes no decision does not write the file
// again, whatever order the set's maps hand their values in.
func TestAManyValueSetIsNotWrittenAgainUnchanged(t *testing.T) {
	var rows []string
	for i := 1; i <= 40; i++ {
		kind := "ban"
		if i%4 == 0 {
			kind = "captcha"
		}
		rows = append(rows, fmt.Sprintf(`{"id":%d,"origin":"crowdsec","type":%q,"scope":"Ip","value":"198.51.100.%d","duration":"4h","scenario":"s"}`, i, kind, i))
	}
	unknown := `{"new":[],"deleted":[{"id":99,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.99","duration":"0s","scenario":"s"}]}`
	h := savedHarness(t, ok(`{"new":[`+strings.Join(rows, ",")+`],"deleted":[]}`), ok(unknown))
	ctx := context.Background()
	if err := h.d.pull(ctx); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(h.cfg.DecisionsFile)
	if err != nil {
		t.Fatalf("before-state: the first pull saved no decisions: %v", err)
	}
	for range 5 {
		h.now = h.now.Add(time.Hour)
		if err := h.d.pull(ctx); err != nil {
			t.Fatal(err)
		}
		if now, err := os.Stat(h.cfg.DecisionsFile); err != nil || !os.SameFile(first, now) {
			t.Fatalf("a delta that changed none of 40 values wrote the file again (stat: %v)", err)
		}
	}
}
