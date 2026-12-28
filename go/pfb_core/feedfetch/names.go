package feedfetch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	nameLookup  = 5 * time.Second // one name at most
	namesBudget = time.Minute     // all names of one call
	namesAtOnce = 16
)

// NameAnswer is what a lookup of one domain name gave: its addresses of the family that was asked for, each once and sorted, so that the same
// answer always looks the same. A name that has addresses of the other family alone did not fail. One whose only answer is 0.0.0.0 or ::
// did: DNSBL, or another DNS blocklist, blocks it, which says nothing about its addresses.
type NameAnswer struct {
	Addrs  []netip.Addr
	Failed bool
}

// Names looks the domain names up for the addresses of one family (issue #6130), several at once, 5 seconds each and one minute in all: a
// name without an answer by then failed.
func (f *Fetcher) Names(ctx context.Context, names []string, ipv6 bool) map[string]NameAnswer {
	return f.names(ctx, names, ipv6, nameLookup, namesBudget)
}

func (f *Fetcher) names(ctx context.Context, names []string, ipv6 bool, each, all time.Duration) map[string]NameAnswer {
	ctx, cancel := context.WithTimeout(ctx, all)
	defer cancel()
	family, other := "ip4", "ip6"
	if ipv6 {
		family, other = other, family
	}
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		slots = make(chan struct{}, namesAtOnce)
		out   = map[string]NameAnswer{}
	)
	for _, name := range slices.Compact(slices.Sorted(slices.Values(names))) {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			answer := f.name(ctx, name, family, other, each)
			mu.Lock()
			out[name] = answer
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

func (f *Fetcher) name(ctx context.Context, name, family, other string, limit time.Duration) NameAnswer {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	found, err := f.lookup(ctx, family, name)
	var addrs []netip.Addr
	for _, a := range found {
		if a = a.Unmap(); a.Is6() == (family == "ip6") && !a.IsUnspecified() {
			addrs = append(addrs, a.WithZone(""))
		}
	}
	if len(addrs) == 0 {
		// No address of the family: only an answer for the other one tells a name that exists from one that failed.
		var dnsErr *net.DNSError
		if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			return NameAnswer{Failed: true}
		}
		found, err = f.lookup(ctx, other, name)
		return NameAnswer{Failed: err != nil || !slices.ContainsFunc(found, func(a netip.Addr) bool { return !a.Unmap().IsUnspecified() })}
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return NameAnswer{Addrs: slices.Compact(addrs)}
}
