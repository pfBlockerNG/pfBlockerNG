package unboundacl

import (
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// The walker's tests judge a config by what pfB-DNS answers from it, end to end: each walk that changed the section is set on
// Core's ACL, as Core sets the section the Outpost sends (#4448).

type ACLAction = dns.ACLAction

const (
	ACLForward = dns.ACLForward
	ACLDrop    = dns.ACLDrop
	ACLRefuse  = dns.ACLRefuse
)

// ACL is a walker and Core's ACL set from it.
type ACL struct {
	w *Walker
	a dns.ACL
}

func NewACL(path string, logf func(format string, args ...any)) *ACL {
	x := &ACL{w: New(path, logf)}
	x.a.Set(x.w.Section())
	return x
}

// Refresh walks again when the config changed, and sets the section on the ACL when it did.
func (x *ACL) Refresh() bool {
	if !x.w.Refresh() {
		return false
	}
	x.a.Set(x.w.Section())
	return true
}

func (x *ACL) Lookup(client netip.Addr) ACLAction { return x.a.Lookup(client) }

// settle refreshes until nothing changes any more, as the Outpost does once a second, and reports whether anything did.
func settle(x *ACL) (changed bool) {
	for x.Refresh() {
		if changed {
			return true // what is not stable never settles
		}
		changed = true
	}
	return changed
}
