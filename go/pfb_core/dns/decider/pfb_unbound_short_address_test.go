package decider

import (
	"bytes"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// Issue #4942: logging a reply must never fail the query. A record too short for its type is logged as Unknown, and the
// client still gets Unbound's answer.
func TestRecordTooShortForItsTypeIsLoggedAsUnknownAndStillAnswered(t *testing.T) {
	for _, c := range []struct {
		name   string
		rtype  uint16
		rdata  []byte
		logged string
	}{
		{"empty A", dnswire.TYPE_A, nil, "Unknown"},
		{"3-byte A", dnswire.TYPE_A, make([]byte, 3), "Unknown"},
		{"empty AAAA", dnswire.TYPE_AAAA, nil, "Unknown"},
		{"15-byte AAAA", dnswire.TYPE_AAAA, make([]byte, 15), "Unknown"},
		{"whole A", dnswire.TYPE_A, []byte{192, 0, 2, 1}, "192.0.2.1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			modCaptureLog(t)
			m, f := moduleWithLogs(t, t.TempDir())
			var rows []string
			m.logSink = func(_, line string) { rows = append(rows, line) }
			query := qtypeWire(t, "q.example.", c.rtype)
			answer := replyTo(t, query, 0, dnswire.RR{Name: "q.example.", Rtype: c.rtype, Rclass: dnswire.CLASS_IN, TTL: 300, Rdata: c.rdata})
			if got := f.Resolve(query, "192.0.2.7", answering(answer).forward, "UDP", "", ""); !bytes.Equal(got, answer) {
				t.Errorf("the client got %x, want Unbound's answer %x", got, answer)
			}
			if len(rows) != 1 || !strings.Contains(rows[0], ",q.example,192.0.2.7,"+c.logged+",") {
				t.Errorf("rows = %q, want one that logs %s", rows, c.logged)
			}
		})
	}
}
