package main

import (
	"context"
	"net/netip"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// trace is what pfB-DNS answers to a query like q, and why (issue #4299), with the Group Policies' Schedules read at at: everything else is
// as it is now. The simulator (#4300) calls it.
func (h *pfbDNS) trace(ctx context.Context, q dns.TraceQuery, at time.Time) (dns.Trace, error) {
	q.Clients = func(text []byte, client netip.Addr) clientpolicy.Explanation {
		g := h.compiled(text)
		return g.Explain(client, h.neighbours.copied().macFor(ctx, g, client), at)
	}
	return h.gateway.Trace(ctx, q)
}
