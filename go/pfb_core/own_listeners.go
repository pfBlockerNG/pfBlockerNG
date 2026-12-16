package main

import (
	"context"
	"maps"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// ownListeners is pfB-DNS's binder on a platform without an Outpost (#4740): Core binds the plan's sockets itself. It keeps each socket
// it bound while the plan wants it, and hands copies, so that a gateway asking again is handed the same ones. It leaves the
// platform's own resolver alone.
type ownListeners struct {
	pem  string // the certificate file (the chain, then the key); "": none was given
	logf func(string, ...any)
	plan atomic.Pointer[dnslisten.Plan] // what pfB-DNS was last configured to listen on; nil: nothing

	mu   sync.Mutex
	held map[string]*os.File // by "<kind> <addr>"

	certWhy string // why the certificate file could not be read last, logged once; the gateway itself logs it at its start
}

// Up has the sockets held match the plan, and hands a copy of each.
func (o *ownListeners) Up(context.Context) (dns.Handed, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	plan := o.plan.Load()
	if plan == nil {
		plan = &dnslisten.Plan{}
	}
	starting := len(o.held) == 0 // nothing is held before a gateway's start, nor after Down
	binds := plan.Binds(o.logf)
	o.drop(func(key string) bool {
		return slices.ContainsFunc(binds, func(b dnslisten.Bind) bool { return b.Kind+" "+b.Addr == key })
	})
	h := dns.Handed{Refused: map[string]string{}}
	for _, b := range binds {
		key := b.Kind + " " + b.Addr
		f, err := o.held[key], error(nil)
		if f == nil {
			if f, err = b.Open(); err == nil {
				o.held[key] = f
			}
		}
		if err == nil {
			f, err = link.Dup(f)
		}
		if err != nil {
			if b.Kind == "udp" || b.Kind == "tcp" {
				key = "udp+tcp " + b.Addr
			}
			h.Refused[key] = dnslisten.Reason(err)
			continue
		}
		h.Sockets = append(h.Sockets, dns.Socket{Kind: b.Kind, Addr: b.Addr, File: f})
	}
	if len(plan.TLS) > 0 {
		h.CertErr = "Core was given no certificate file (--dns-tls-pem)"
		if o.pem != "" {
			h.Cert, h.CertErr = dnslisten.ReadPEM(o.pem)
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
	o.mu.Lock()
	defer o.mu.Unlock()
	o.drop(func(string) bool { return false })
}

// drop closes the sockets keep does not want; the caller holds o.mu.
func (o *ownListeners) drop(keep func(key string) bool) {
	maps.DeleteFunc(o.held, func(key string, f *os.File) bool {
		if keep(key) {
			return false
		}
		_ = f.Close()
		return true
	})
}
