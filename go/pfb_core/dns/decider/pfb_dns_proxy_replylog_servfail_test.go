package decider

import (
	"bytes"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// A reply that does not parse gets the rows a reply with its header's rcode gets: a SERVFAIL its reply row and its
// servfail row, as a SERVFAIL Unbound sent whole does; any other rcode its reply row alone.
func TestAReplyThatDoesNotParseGetsTheRowsOfItsHeadersRcode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rcode uint16
		want  []string
	}{
		{"SERVFAIL", RCODE_SERVFAIL, []string{
			"DNS-reply,2026-10-18 12:00:00,reply,A,A,Unk,allowed.example,192.0.2.10,ServFail,unk,Unknown,,",
			"DNS-reply,2026-10-18 12:00:00,servfail,A,A,Unk,allowed.example,192.0.2.10,ServFail,unk,Unknown,,",
		}},
		{"NOERROR", RCODE_NOERROR, []string{
			"DNS-reply,2026-10-18 12:00:00,reply,A,A,Unk,allowed.example,192.0.2.10,Unknown,unk,Unknown,,",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, rows := replyLogRows(t, "")
			unreadable := append(header(0x1234, dnswire.QR|dnswire.RD|dnswire.RA|tc.rcode, 1, 0, 0, 0), 5, 'a', 'b') // a 5-octet label, 2 present
			if got := f.Resolve(qtypeWire(t, allowed, 1), testClient, answering(unreadable).forward, "Unknown", "", ""); !bytes.Equal(got, unreadable) {
				t.Errorf("reply = %x, want Unbound's bytes unchanged", got)
			}
			if !slices.Equal(*rows, tc.want) {
				t.Errorf("rows = %q, want %q", *rows, tc.want)
			}
		})
	}
}
