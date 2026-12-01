package dns

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// The wire side of the issue #3694 tests: queries, the check of a name answer, and the address-table verb's frame. Nothing
// here names a symbol of the gateway, so it reads the same against any build of it.

const (
	nameFQDN = "fw.example.lan."
	nameV4   = "192.0.2.7" // documentation addresses: never an address the rig is on
	nameV6   = "2001:db8::7"
)

func nameQuery(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	return ddrQuery(t, 0x3694, name, typ, 0)
}

// requireNameAnswer requires the reply to be a name answer: header, question and sections as the contract has them (NOERROR,
// AA, RA, RD and CD copied, the question as asked), one record of owner and addr with a TTL of 300, nothing else.
func requireNameAnswer(t *testing.T, query, reply []byte, owner, addr string) {
	t.Helper()
	requireDDR(t, query, reply, ddrWant{answers: []string{ddrAddrRR(owner, addr)}})
}
