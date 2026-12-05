package dns

import (
	"context"
	"strings"
	"testing"
)

// refusingBinder hands no socket and refuses each listener with reason, as the Outpost does when the DNS Resolver cannot be moved.
type refusingBinder struct{ reason string }

func (b refusingBinder) Up(context.Context) (Handed, error) {
	return Handed{Refused: map[string]string{"udp 127.0.0.1:53": b.reason, "tcp 127.0.0.1:53": b.reason, "dot 127.0.0.1:853": b.reason}}, nil
}

func (refusingBinder) Down(context.Context) {}

// Scenario (#4303): the Outpost refuses every DNS listener for one reason (a Resolver move it could not make). The start fails with
// that reason in its error, so the gateway's last error line, which the DNS General page shows as the service, says why.
func TestAStartWhoseListenersAreAllRefusedForOneReasonFailsWithIt(t *testing.T) {
	cfg, logs := lifecycleConfig(t)
	why := "the DNS Resolver cannot be moved: remove the port: line"
	cfg.binder = refusingBinder{reason: why}
	srv, err := startBound(cfg, logs.logf)
	if err == nil {
		srv.shutdown()
		t.Fatal("start served although every listener was refused")
	}
	if !strings.Contains(err.Error(), "no address could be bound: "+why) {
		t.Errorf("start error %q, want the one reason every listener was refused for", err)
	}
}
