package dns

import (
	"errors"
	"net/netip"
)

// listenerSet is every listener the gateway serves, by `<kind> <host:port>`, and the refusals of its start. start() fills it
// before the control socket serves; after that the control socket only reads it.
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

// refuse records why the start's bind of kind on host:port was refused, under the key track gives that listener.
// A host that is not an IP address has no key: the start's log line says why.
func refuse(refused map[string]string, kind, host string, port int, err error) {
	ap, aerr := bindAddr(host, port)
	if aerr != nil {
		return
	}
	reason := err
	if inner := errors.Unwrap(err); inner != nil { // listenError wraps the bind's own error
		reason = inner
	}
	refused[kind+" "+ap.String()] = reason.Error()
}
