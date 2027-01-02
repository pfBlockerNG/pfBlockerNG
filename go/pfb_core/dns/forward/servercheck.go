package forward

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// ServerCheck is whether one server works, per address it was asked at, as DNS > Status shows it (#4410).
type ServerCheck struct {
	Server    string         `json:"server"`
	Host      string         `json:"host,omitempty"`
	Addresses []AddressCheck `json:"addresses"`        // the address given, or each the bootstrap resolved for the host
	Reason    string         `json:"reason,omitempty"` // why no address was asked
	reason.Why
}

// Why no address was asked.
var (
	bootstrapUnresolved = reason.New("bootstrap_unresolved", "the bootstrap servers did not resolve %s", "host")
	bootstrapTimeout    = reason.New("bootstrap_timeout", "the check timed out before the bootstrap servers resolved %s", "host")
)

// AddressCheck is one address's answer (one relay URL for ODoH): which transport, its RCODE when not NOERROR, or why none answered.
// An answer works when NOERROR or NXDOMAIN; any other RCODE is why it does not.
type AddressCheck struct {
	Address   string    `json:"address"`
	Works     bool      `json:"works"`
	Transport Transport `json:"transport"` // the one that answered; the server's own when none did
	Rcode     string    `json:"rcode,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

// CheckServers asks each server the root's NS the way the forwarder asks it (its clients, TLS and certificate verification),
// at each of its addresses over each of its transports, all at once, each exchange bounded by timeout; the first transport in its
// order that answers is the address's. A router of its own: the live one's kept transports and health are untouched. ctx bounds
// the whole check.
func CheckServers(ctx context.Context, servers []Server, bootstrap []netip.AddrPort, conf *tls.Config, timeout time.Duration) []ServerCheck {
	out := make([]ServerCheck, len(servers))
	r := NewWith(Config{Servers: servers, Bootstrap: bootstrap, Timeout: timeout}, nil, nil, func(string, ...any) {}, Seams{TLS: conf})
	if r == nil {
		return out
	}
	defer r.Close()
	var wg sync.WaitGroup
	for i, u := range r.def.upstreams {
		wg.Go(func() { out[i] = u.check(ctx) })
	}
	wg.Wait()
	return out
}

func (u *upstream) check(ctx context.Context) ServerCheck {
	c := ServerCheck{Server: u.s.String(), Host: u.s.Host, Addresses: []AddressCheck{}}
	addrs := u.endpoints(ctx)
	if len(addrs) == 0 {
		why := bootstrapUnresolved
		if dl, ok := ctx.Deadline(); ctx.Err() != nil || ok && !time.Now().Before(dl) { // a read deadline at ctx's runs out first
			why = bootstrapTimeout
		}
		r := why.With(u.s.Host)
		c.Reason, c.Why = r.Message, r.Why()
		return c
	}
	order := u.s.Transport.order()
	type answer struct {
		reply []byte
		err   error
	}
	answers := make([][]answer, len(addrs))
	var wg sync.WaitGroup
	for ai, a := range addrs {
		answers[ai] = make([]answer, len(order))
		for ti, t := range order {
			wg.Go(func() {
				got := &answers[ai][ti]
				got.reply, got.err = u.ask(ctx, t, []netip.Addr{a}, hopEDNS(probeQuery()))
			})
		}
	}
	wg.Wait()
	for ai, a := range addrs {
		address := a.String()
		if u.s.Transport == ODoH {
			address = u.s.RelayURL
		}
		ac := AddressCheck{Address: address, Transport: u.s.Transport}
		var why []string
		for ti, got := range answers[ai] {
			if got.err == nil {
				ac.Transport, ac.Rcode, why = order[ti], rcodeName(got.reply[3]&0x0f), nil
				if ac.Works = ac.Rcode == "" || ac.Rcode == "NXDOMAIN"; !ac.Works { // a server that refuses or fails the root's NS will not work
					ac.Reason = ac.Rcode
				}
				break
			}
			why = append(why, fmt.Sprintf("%s: %v", order[ti], got.err))
		}
		if why != nil {
			ac.Reason = strings.Join(why, "\n")
		}
		c.Addresses = append(c.Addresses, ac)
	}
	return c
}

// rcodeName is a reply's RCODE as DNS names it; empty for NOERROR.
func rcodeName(rcode byte) string {
	if name, ok := map[byte]string{0: "", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}[rcode]; ok {
		return name
	}
	return fmt.Sprintf("RCODE %d", rcode)
}
