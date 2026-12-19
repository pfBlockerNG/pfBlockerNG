package dns

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math/rand/v2"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// safeSearchEvery is how often the SafeSearch targets are resolved again.
const safeSearchEvery = 15 * time.Minute

// safeSearchLateFor is how long a target is looked up for after a query that did not wait for it (issue #5031).
const safeSearchLateFor = 2 * time.Second

// safeSearchAddrs are a SafeSearch target's last good addresses; the zero Addr is none.
type safeSearchAddrs struct {
	V4 netip.Addr `json:"v4,omitzero"`
	V6 netip.Addr `json:"v6,omitzero"`
}

// safeSearch holds the last good addresses of the SafeSearch targets (issue #4388), which the decider answers with when its live
// chase of a target finds none. They are kept in memory beside the DNSBL snapshot, so that a new address swaps no generation, and in
// the file at path, which the next Core starts from. The Gateway holds it, so it outlives a restart of the Gateway's server.
type safeSearch struct {
	path string // "": kept in memory alone
	logf func(format string, args ...any)
	kick chan struct{} // the table of targets may have changed
	slow chan string   // the targets late was told of

	refreshing sync.Mutex // held for a whole refresh: a server that did not stop in time may run one beside its successor's

	mu      sync.Mutex
	addrs   map[string]safeSearchAddrs
	unsaved bool                     // an address changed since the last save that worked
	turns   map[string]chan struct{} // full while the target is looked up: one lookup of each at a time
}

func newSafeSearch(path string, logf func(format string, args ...any)) *safeSearch {
	s := &safeSearch{path: path, logf: logf, kick: make(chan struct{}, 1), slow: make(chan string, 16),
		addrs: map[string]safeSearchAddrs{}, turns: map[string]chan struct{}{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) { // "" too
		return s
	}
	read := map[string]safeSearchAddrs{}
	if err == nil {
		err = json.Unmarshal(b, &read)
	}
	if err != nil {
		logf("the SafeSearch addresses kept in %s cannot be read, they are resolved again: %v", path, err)
	} else if read != nil { // a file of "null"
		s.addrs = read
	}
	return s
}

// lookup is target's last good addresses, "" for none.
func (s *safeSearch) lookup(target string) (v4, v6 string) {
	s.mu.Lock()
	a := s.addrs[target]
	s.mu.Unlock()
	if a.V4.IsValid() {
		v4 = a.V4.String()
	}
	if a.V6.IsValid() {
		v6 = a.V6.String()
	}
	return v4, v6
}

// late has run look target up for safeSearchLateFor: a query was answered without waiting for it. The next such query tells of a target
// dropped here.
func (s *safeSearch) late(target string) {
	select {
	case s.slow <- target:
	default:
	}
}

// wake has run resolve the targets now.
func (s *safeSearch) wake() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// run resolves targets through ask at once, at each wake and at each tick, and those late is told of beside that, until ctx ends.
func (s *safeSearch) run(ctx context.Context, targets func() []string, ask forwarder, tick <-chan time.Time) {
	var late sync.WaitGroup
	defer late.Wait()
	late.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case target := <-s.slow:
				turn := s.turn(target)
				select {
				case turn <- struct{}{}:
				default: // it is being looked up
					continue
				}
				late.Go(func() {
					defer func() { <-turn }()
					ctx, cancel := context.WithCancel(ctx) // not a deadline, which would count against the server's health
					defer cancel()
					defer time.AfterFunc(safeSearchLateFor, cancel).Stop()
					s.update(ctx, target, ask)
				})
			}
		}
	})
	for {
		s.refresh(ctx, targets(), ask)
		select {
		case <-ctx.Done():
			return
		case <-s.kick:
		case <-tick:
		}
	}
}

// refresh updates each target, and saves what changed since the last save.
func (s *safeSearch) refresh(ctx context.Context, targets []string, ask forwarder) {
	s.refreshing.Lock()
	defer s.refreshing.Unlock()
	for _, target := range targets {
		turn := s.turn(target)
		turn <- struct{}{} // after a late lookup, which may have had too little time
		s.update(ctx, target, ask)
		<-turn
	}
	s.save()
}

// turn is what a lookup of target holds.
func (s *safeSearch) turn(target string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.turns[target] == nil {
		s.turns[target] = make(chan struct{}, 1)
	}
	return s.turns[target]
}

// update resolves target's A and AAAA through ask, for a caller that has its turn. A target that gives neither keeps both; one that gives
// one of them loses the other when it answers that it has none.
func (s *safeSearch) update(ctx context.Context, target string, ask forwarder) {
	var v4, v6 netip.Addr
	var answered4, answered6 bool
	var both sync.WaitGroup
	both.Go(func() { v4, answered4 = resolveAddr(ctx, target, dnsmessage.TypeA, ask) })
	both.Go(func() { v6, answered6 = resolveAddr(ctx, target, dnsmessage.TypeAAAA, ask) })
	both.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !v4.IsValid() && !v6.IsValid() {
		return
	}
	last := s.addrs[target]
	next := last
	if answered4 {
		next.V4 = v4
	}
	if answered6 {
		next.V6 = v6
	}
	if next != last {
		s.addrs[target], s.unsaved = next, true
	}
}

// save writes the addresses to path if one changed since the last write that worked.
func (s *safeSearch) save() {
	s.mu.Lock()
	if !s.unsaved || s.path == "" {
		s.mu.Unlock()
		return
	}
	b, err := json.Marshal(s.addrs)
	s.unsaved = false
	s.mu.Unlock()
	if err == nil { // outside the lock: a query never waits for the disk
		err = writeSynced(s.path+".tmp", b)
	}
	if err == nil {
		err = os.Rename(s.path+".tmp", s.path)
	}
	if err != nil {
		s.logf("the SafeSearch addresses cannot be saved, the next refresh tries again: %v", err)
		s.mu.Lock()
		s.unsaved = true
		s.mu.Unlock()
	}
}

// writeSynced writes path and syncs it, so that a rename after it cannot leave an empty file at a power loss.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Sync(), f.Close())
}

// resolveAddr asks for host's address of type qtype: the first one answered that a client can be sent to (a filtering upstream's 0.0.0.0
// or :: is none), the zero Addr for none. answered is false when the reply
// does not say which addresses host has: the query failed, or the reply is cut or holds a null address.
func resolveAddr(ctx context.Context, host string, qtype dnsmessage.Type, ask forwarder) (addr netip.Addr, answered bool) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return addr, false
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(rand.IntN(65536)), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: qtype, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		return addr, false
	}
	var reply dnsmessage.Message
	if reply.Unpack(ask(ctx, wire)) != nil || reply.RCode != dnsmessage.RCodeSuccess {
		return addr, false
	}
	null := false
	for _, rr := range reply.Answers {
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			addr = netip.AddrFrom4(b.A)
		case *dnsmessage.AAAAResource:
			addr = netip.AddrFrom16(b.AAAA)
		}
		if rr.Header.Type == qtype {
			if addr.IsGlobalUnicast() {
				return addr, true
			}
			null = true
		}
	}
	return netip.Addr{}, !null && !reply.Truncated
}

// askSelf asks what pfB-DNS forwards its clients' queries to, for a question of its own: the configured servers, or Unbound.
func (g *gateway) askSelf(ctx context.Context, wire []byte) []byte {
	ctx, cancel := context.WithTimeout(ctx, 2*g.timeout+g.grace)
	defer cancel()
	loop := netip.MustParseAddrPort("127.0.0.1:53")
	return g.via(func(ctx context.Context, w []byte) []byte { return g.up.exchangeUDPThenTCP(ctx, loop, loop, w) })(ctx, wire)
}
