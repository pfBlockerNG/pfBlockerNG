package main

import (
	"context"
	"net/netip"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// trace is what pfB-DNS answers to a query like q, and why (issue #4299), with the Group Policies' Schedules read at at: everything else is
// as it is now.
func (h *pfbDNS) trace(ctx context.Context, q dns.TraceQuery, at time.Time) (dns.Trace, error) {
	return h.tracer(at)(ctx, q)
}

// tracer is trace for several queries of one call (#4300), which share one look at the neighbour table.
func (h *pfbDNS) tracer(at time.Time) func(context.Context, dns.TraceQuery) (dns.Trace, error) {
	neighbours := h.neighbours.copied()
	return func(ctx context.Context, q dns.TraceQuery) (dns.Trace, error) {
		q.Clients = func(text []byte, client netip.Addr) clientpolicy.Explanation {
			g := h.compiled(text)
			return g.Explain(client, neighbours.macFor(ctx, g, client), at)
		}
		return h.gateway.Trace(ctx, q)
	}
}
