package dns

import "testing"

// Issue #5031: the decider gives a forward up once it answers without it, so a client's connection can be over, and its pool closed, while a
// retry still runs. The pool keeps no connection then, as nothing would close it.
func TestARetryThatEndsAfterItsPoolClosedLeavesNoConnection(t *testing.T) {
	f := newFakeUpstream(t)
	p := newUpstream(f.addr, watchdog).newPool(headerFor(t, "ipv4 tcp"))
	p.close()
	if p.exchange(t.Context(), buildQuery(t, 0x5031, "late.example.", true)) == nil {
		t.Fatal("no reply: the retry did not run")
	}
	if len(p.idle) != 0 {
		t.Errorf("%d connections are left in the closed pool", len(p.idle))
	}
}
