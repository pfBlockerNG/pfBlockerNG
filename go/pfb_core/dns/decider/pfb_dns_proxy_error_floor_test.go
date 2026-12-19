package decider

import (
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/paritycorpus"
)

// An error line that one client query (or the zone it asks about) can bring about again on every query goes to a log nothing
// rotates. Each such line is logged at most once per SILENCE_LOG_INTERVAL: repeating the query inside the interval adds
// nothing, and the next one after it is logged again. The client's answer is the same either way.

// countLines is how many logged lines carry `marker`.
func countLines(lines []string, marker string) int {
	n := 0
	for _, line := range lines {
		if strings.Contains(line, marker) {
			n++
		}
	}
	return n
}

func TestAReplyThatDoesNotParseIsLoggedOncePerIntervalHoweverOftenItIsAsked(t *testing.T) {
	f := newTestFrontend(t)
	out := captureLog(t)
	var now time.Duration
	f.monotonic = func() time.Duration { return now }
	garbage := append(header(0x4242, dnswire.QR|dnswire.RD|dnswire.RA, 1, 0, 0, 0), 5, 'a', 'b') // a 5-octet label, 2 present
	ask := func() {
		t.Helper()
		reply := f.Resolve(queryWire(t, allowed, dnswire.RD), testClient, answering(garbage).forward, "UDP", "", "")
		wantBare(t, "malformed", reply, 0x4242, dnswire.QR|dnswire.RA|dnswire.RD|RCODE_SERVFAIL, RCODE_SERVFAIL, question(allowed, dnswire.CLASS_IN))
	}
	ask()
	ask()
	now = SILENCE_LOG_INTERVAL - time.Millisecond
	ask()
	if lines := logLines(out); len(lines) != 1 || !strings.HasPrefix(lines[0], "pfb_dns_proxy error: ") {
		t.Fatalf("three malformed replies inside one interval logged %q, want one error line", lines)
	}
	now = SILENCE_LOG_INTERVAL
	ask()
	if lines := logLines(out); len(lines) != 2 {
		t.Fatalf("a malformed reply once the interval has passed brought the log to %q, want a second line", lines)
	}
}

func TestAChaseReplyThatDoesNotParseIsLoggedOncePerIntervalHoweverOftenItIsAsked(t *testing.T) {
	out := captureLog(t)
	f := newFrontend(ssBoot(t))
	var now time.Duration
	f.monotonic = func() time.Duration { return now }
	garbage := func([]byte) []byte {
		return append(header(0x4242, dnswire.QR|dnswire.RD|dnswire.RA, 1, 0, 0, 0), 5, 'a', 'b')
	}
	u := paritycorpus.NewFakeUnbound(ssZone())
	ask := func() {
		t.Helper()
		reply := parse(t, f.Resolve(ssQuery(t, ssDuck, dnswire.TYPE_A, ssQ{}), ssClient, ssForward(t, u, map[string]func([]byte) []byte{ssTarget: garbage}), "Unknown", "", ""))
		if reply.Rcode() != RCODE_SERVFAIL || len(reply.Answers) != 0 {
			t.Fatalf("(rcode, answers) = (%d, %d), want a bare SERVFAIL", reply.Rcode(), len(reply.Answers))
		}
	}
	ask()
	ask()
	now = SILENCE_LOG_INTERVAL - time.Millisecond
	ask()
	if lines := logLines(out); len(lines) != 1 || !strings.HasPrefix(lines[0], "pfb_dns_proxy error: ") {
		t.Fatalf("three unreadable chase replies inside one interval logged %q, want one error line", lines)
	}
	now = SILENCE_LOG_INTERVAL
	ask()
	if lines := logLines(out); len(lines) != 2 {
		t.Fatalf("an unreadable chase reply once the interval has passed brought the log to %q, want a second line", lines)
	}
}
