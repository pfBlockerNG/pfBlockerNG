package decider

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// A query name with a label that is not UTF-8 is evaluated by its printed name, and that writes no py_error.log row: the label is
// the client's, so a client could otherwise add one row per query to a log of the module's own errors.
func TestAQueryWithALabelThatIsNotUTF8WritesNoErrorRow(t *testing.T) {
	f := newFrontend(ssBoot(t)) // a module with a feed: DNSBL evaluates every A query
	out := captureLog(t)
	const name = `\255.example.`
	for range 3 {
		query := queryWire(t, name, dnswire.RD)
		upstream := replyTo(t, query, 0, dnswire.RR{Name: name, Rtype: dnswire.TYPE_A, Rclass: dnswire.CLASS_IN, TTL: 60, Rdata: []byte{192, 0, 2, 1}})
		reply := parse(t, f.Resolve(query, testClient, answering(upstream).forward, "UDP", "", ""))
		if reply.Rcode() != RCODE_NOERROR || len(reply.Answers) != 1 {
			t.Fatalf("(rcode, answers) = (%d, %d), want Unbound's one answer: the query is still answered", reply.Rcode(), len(reply.Answers))
		}
	}
	if rows := drainPyError(); rows != "" {
		t.Errorf("py_error.log = %q, want no row for the client's label", rows)
	}
	if lines := logLines(out); len(lines) != 0 {
		t.Errorf("log = %q, want nothing", lines)
	}
}
