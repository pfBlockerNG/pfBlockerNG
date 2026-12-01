package crowdsec

import (
	"context"
	"net/http"
	"testing"
)

// A bouncer that starts while the LAPI does not answer knows no bans yet: the tables keep what they hold, so a Core restart
// during a LAPI outage leaves no window in which banned addresses pass (#4303). The first successful pull replaces them.
func TestAFailedFirstPullLeavesWhatTheTablesHold(t *testing.T) {
	h := newHarness(t, lapiReply{http.StatusBadGateway, `upstream down`}, ok(startupBody))
	h.pf.setTable("crowdsec_v4", "192.0.2.99")
	h.pf.setTable("crowdsec_v6", "2001:db8::99")
	ctx := context.Background()
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.d.pull(ctx); err == nil {
		t.Fatal("pull against a 502 = nil")
	}
	assertTable(t, h.pf, "crowdsec_v4", "192.0.2.99")
	assertTable(t, h.pf, "crowdsec_v6", "2001:db8::99")

	if err := h.d.pull(ctx); err != nil {
		t.Fatal(err)
	}
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
}
