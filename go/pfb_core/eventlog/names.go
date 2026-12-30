package eventlog

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
)

// The bounds of the addresses' names: how many are looked up at once, for how long, how many events wait for them, and how many names
// are kept for how long, one that could not be asked for a shorter time. Past a bound an event gets no name, rather than wait for the
// lookups of others.
const (
	maxLookups = 128
	lookupWait = 5 * time.Second
	maxWaiting = maxQueued
	maxNames   = 10000
	nameTTL    = 24 * time.Hour
	failedTTL  = 5 * time.Minute
)

// names are the host names of addresses, looked up in the background; the writer's alone.
type names struct {
	lookup  func(context.Context, string) ([]string, error)
	logf    func(string, ...any)
	kept    map[netip.Addr]keptName
	waiting map[netip.Addr][]arrival // the events of each address that is looked up
	events  int                      // how many those are
	answers chan found               // has room for every lookup, so that none waits for the writer
}

type keptName struct {
	name    string
	expires time.Time
}

// found is a lookup's answer.
type found struct {
	addr netip.Addr
	name string
	ttl  time.Duration
}

func newNames(lookup func(context.Context, string) ([]string, error), logf func(string, ...any)) names {
	return names{lookup: lookup, logf: logf, kept: map[netip.Addr]keptName{}, waiting: map[netip.Addr][]arrival{}, answers: make(chan found, maxLookups)}
}

// name is addr's name at now. Without one yet it is looked up, and a waits for its answer (false).
func (n *names) name(ctx context.Context, addr netip.Addr, a arrival, now time.Time) (string, bool) {
	if k, ok := n.kept[addr]; ok && now.Before(k.expires) {
		return k.name, true
	}
	waiting, asked := n.waiting[addr]
	if n.events >= maxWaiting || !asked && len(n.waiting) >= maxLookups {
		return unknown, true
	}
	n.waiting[addr] = append(waiting, a)
	n.events++
	if !asked {
		go func() {
			f := found{addr, unknown, failedTTL}
			contain.Do(n.logf, "a host name's lookup", func() { f = n.find(ctx, addr) })
			n.answers <- f
		}()
	}
	return "", false
}

func (n *names) find(ctx context.Context, addr netip.Addr) found {
	ctx, cancel := context.WithTimeout(ctx, lookupWait)
	defer cancel()
	got, err := n.lookup(ctx, addr.String())
	var dns *net.DNSError
	switch {
	case len(got) > 0: // some of the names may be no host's: the others count
		return found{addr, cmp.Or(strings.TrimSuffix(got[0], "."), unknown), nameTTL}
	case err == nil || errors.As(err, &dns) && dns.IsNotFound:
		return found{addr, unknown, nameTTL}
	}
	return found{addr, unknown, failedTTL}
}

// answer keeps an answer, and gives the events that waited for it.
func (n *names) answer(a found, now time.Time) (string, []arrival) {
	if len(n.kept) >= maxNames {
		for addr, k := range n.kept {
			if !now.Before(k.expires) {
				delete(n.kept, addr)
			}
		}
		if len(n.kept) >= maxNames { // all are in use: they are looked up again
			clear(n.kept)
		}
	}
	n.kept[a.addr] = keptName{a.name, now.Add(a.ttl)}
	waited := n.waiting[a.addr]
	delete(n.waiting, a.addr)
	n.events -= len(waited)
	return a.name, waited
}

// giveUp gives every event that waits.
func (n *names) giveUp() []arrival {
	var all []arrival
	for _, events := range n.waiting {
		all = append(all, events...)
	}
	clear(n.waiting)
	n.events = 0
	return all
}
