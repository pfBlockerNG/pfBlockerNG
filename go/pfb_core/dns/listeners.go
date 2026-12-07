package dns

import (
	"net/netip"
)

// listenerSet is every listener the gateway serves, by `<kind> <host:port>`, and the refusals of its start. start() fills it
// before the gateway serves; after that the applied status (Gateway.Status) only reads it.
type listenerSet struct {
	g       *gateway
	cfg     config
	trusted []netip.Prefix
	served  map[string]func() // closeNow of each
	refused map[string]string // start-time bind refusals by key, cleared by track when the key is served
}

func newListenerSet(g *gateway, cfg config) *listenerSet {
	s := &listenerSet{g: g, cfg: cfg, served: map[string]func(){}}
	if len(cfg.dohListen)+len(cfg.dohListen443) > 0 {
		s.trusted = parseTrusted(cfg.dohTrusted, g.logf)
	}
	return s
}

func (s *listenerSet) track(kind string, ap netip.AddrPort, closeNow func()) {
	key := kind + " " + ap.String()
	s.served[key] = closeNow
	delete(s.refused, key) // served now: the refusal the start made of key no longer stands
}
