package main

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync/atomic"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// ownListeners is pfB-DNS's binder on a platform without an Outpost (#4740): Core binds the plan's sockets itself. While the
// gateway runs it keeps each socket the plan wants, and hands copies, so that a gateway asking again is handed the same ones; a gateway
// that restarts calls Down first, which closes them all. It leaves the platform's own resolver alone. Only the gateway's goroutine calls
// Up and Down, so what they touch has no lock; plan is another's to set.
type ownListeners struct {
	pem  string // the certificate file (the chain, then the key); "": none was given
	logf func(string, ...any)
	plan atomic.Pointer[dnslisten.Plan] // what pfB-DNS was last configured to listen on; nil: nothing

	held    map[string]*os.File // by Bind.Key
	certWhy string              // why the certificate file could not be read last, logged once; the gateway itself logs it at its start
}

// Up has the sockets held match the plan, and hands a copy of each.
func (o *ownListeners) Up(context.Context) (dns.Handed, error) {
	plan := o.plan.Load()
	if plan == nil {
		plan = &dnslisten.Plan{}
	}
	starting := len(o.held) == 0 // nothing is held before a gateway's start, nor after Down
	binds := plan.Binds(o.logf)
	o.keep(binds)
	h := dns.Handed{Refused: map[string]string{}}
	for _, b := range binds {
		key := b.Key()
		f, err := o.held[key], error(nil)
		if f == nil {
			if f, err = b.Open(); err == nil {
				o.held[key] = f
			}
		}
		if err != nil {
			if b.Kind == "udp" || b.Kind == "tcp" {
				key = "udp+tcp " + b.Addr
			}
			h.Refused[key] = dnslisten.Reason(err)
			continue
		}
		if f, err = link.Dup(f); err != nil { // no refusal: the socket is there, and a gateway serving on it must not restart
			for _, s := range h.Sockets {
				_ = s.File.Close()
			}
			return dns.Handed{}, fmt.Errorf("%s: %w", key, err)
		}
		h.Sockets = append(h.Sockets, dns.Socket{Kind: b.Kind, Addr: b.Addr, File: f})
	}
	if len(plan.TLS) > 0 {
		h.CertErr = "Core was given no certificate file (--dns-tls-pem)"
		if o.pem != "" {
			if h.Cert, h.CertErr = dnslisten.ReadPEM(o.pem); h.CertErr == "" && len(h.Cert) == 0 {
				h.CertErr = o.pem + ": is empty"
			}
		}
	}
	if !starting && h.CertErr != "" && h.CertErr != o.certWhy {
		o.logf("TLS certificate not handed over: %s", h.CertErr)
	}
	o.certWhy = h.CertErr
	return h, nil
}

// Down closes every socket held.
func (o *ownListeners) Down(context.Context) {
	o.keep(nil)
}

// keep closes every socket held that is none of binds.
func (o *ownListeners) keep(binds []dnslisten.Bind) {
	maps.DeleteFunc(o.held, func(key string, f *os.File) bool {
		if slices.ContainsFunc(binds, func(b dnslisten.Bind) bool { return b.Key() == key }) {
			return false
		}
		_ = f.Close()
		return true
	})
}
