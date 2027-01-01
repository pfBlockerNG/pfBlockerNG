package forward

import (
	"cmp"
	"context"
)

// Hop is where one exchange of a trace went (issue #4299). Route is "unbound", "default" (Standalone), "fallback", "domain:" and the
// domain, or "local" for a name that pfB-DNS answered itself (#4357); "" when none was reached.
type Hop struct {
	Route          string  `json:"route"`
	Cached         bool    `json:"cached,omitempty"` // the reply is of the router's cache: no server was asked
	Servers        []Asked `json:"servers,omitempty"`
	SelectedServer string  `json:"selectedServer,omitempty"`
}

// Asked is one server asked, in order: how it answered, or why it did not.
type Asked struct {
	Server    string    `json:"server"`
	Transport Transport `json:"transport,omitempty"`
	Rcode     string    `json:"rcode,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// Tracer sends the queries of one trace as a Router would now: over connections of its own, and with copies of what the Router knows of
// its servers, so that the Router keeps its cache, its servers' health and its fallback as they are. It is for one goroutine.
type Tracer struct{ r *Router }

// Tracer is a Tracer of r as it stands; Close it. That of a nil Router, which forwards nothing itself, asks Unbound alone.
func (r *Router) Tracer() *Tracer {
	if r == nil {
		return &Tracer{}
	}
	cfg := r.cfg
	cfg.CacheSize = 0 // it reads r's
	t := NewWith(cfg, r.probe, nil, func(string, ...any) {}, Seams{TLS: r.tls, ProbeEvery: r.every})
	t.now, t.dial = r.now, r.dial
	if r.cache != nil {
		t.cache = &cache{c: r.cache.c, max: r.cache.max, clears: r.cache.clears, traced: true}
	}
	t.unboundMisses.Store(r.unboundMisses.Load())
	t.down.Store(r.down.Load())
	to := t.routes()
	for i, rt := range r.routes() {
		for j, u := range rt.upstreams {
			u.copyTo(to[i].upstreams[j])
		}
	}
	return &Tracer{t}
}

// copyTo has to know what u knows that decides whether and where the server is asked.
func (u *upstream) copyTo(to *upstream) {
	u.mu.Lock()
	defer u.mu.Unlock()
	to.addrs, to.addrsUntil, to.kept, to.next, to.failures, to.downUntil = u.addrs, u.addrsUntil, u.kept, u.next, u.failures, u.downUntil
}

// Close closes the trace's connections.
func (t *Tracer) Close() { t.r.Close() }

// Exchange is Router.Exchange, with where the query went.
func (t *Tracer) Exchange(ctx context.Context, wire []byte, unbound func(context.Context, []byte) []byte) ([]byte, Hop) {
	if t.r == nil {
		reply := unbound(ctx, wire)
		return reply, Hop{Route: "unbound", Servers: []Asked{unboundAsked(reply)}}
	}
	var hop Hop
	t.r.hop = &hop
	reply := t.r.Exchange(ctx, wire, unbound)
	return reply, hop
}

// saw adds a server asked on route to a trace's hop; the last one names the route.
func (r *Router) saw(route string, a Asked) {
	if r.hop != nil {
		r.hop.Route, r.hop.Servers = route, append(r.hop.Servers, a)
	}
}

// asked is how u answered with reply just now.
func (u *upstream) asked(reply []byte) Asked {
	s := u.state()
	if reply == nil {
		return Asked{Server: s.Server, Error: cmp.Or(s.LastError, noAnswer)}
	}
	return Asked{Server: s.Server, Transport: s.Transport, Rcode: Rcode(reply)}
}

const noAnswer = "no answer"

// unboundAsked is Unbound that answered with reply, nil for none.
func unboundAsked(reply []byte) Asked {
	if len(reply) < 12 { // no DNS header: the decider takes it for none
		return Asked{Server: "unbound", Error: noAnswer}
	}
	return Asked{Server: "unbound", Rcode: Rcode(reply)}
}

// Rcode is the RCODE of a reply as DNS names it.
func Rcode(reply []byte) string { return cmp.Or(rcodeName(reply[3]&0x0f), "NOERROR") }
