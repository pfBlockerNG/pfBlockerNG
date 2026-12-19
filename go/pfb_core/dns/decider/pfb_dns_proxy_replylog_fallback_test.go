package decider

import (
	"bytes"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// A reply Unbound relays but the decider cannot parse still reaches the client as it is, and the lookup still has its
// dns_reply.log row: the query's name and type, the client, and the rcode its header carries, with no answer to read.
func TestAReplyThatDoesNotParseStillGetsARowWithTheRcodeOfItsHeader(t *testing.T) {
	f, rows := replyLogRows(t, "")
	unreadable := append(header(0x1234, dnswire.QR|dnswire.RD|dnswire.RA|RCODE_NXDOMAIN, 1, 0, 0, 0), 5, 'a', 'b') // a 5-octet label, 2 present
	if got := f.Resolve(qtypeWire(t, allowed, 1), testClient, answering(unreadable).forward, "Unknown", "", ""); !bytes.Equal(got, unreadable) {
		t.Errorf("reply = %x, want Unbound's bytes unchanged", got)
	}
	want := []string{"DNS-reply,2026-10-18 12:00:00,reply,A,A,Unk,allowed.example,192.0.2.10,NXDOMAIN,unk,Unknown,,"}
	if !slices.Equal(*rows, want) {
		t.Errorf("rows = %q, want %q", *rows, want)
	}
}
