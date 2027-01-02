package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/kea"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/unboundacl"
)

// The platform document's clocks (#4448): the settings job's DNS facts, Kea's leases, each read bounded by leaseWait, and the
// Resolver's ACL, whose walk reads its config again only when a file it read changed. A
// refresh holds PHP's notice back at most refreshWait (PHP gives PlatformChanged 5s), and Core's request waits at most
// firstPassWait for the first pass.
const (
	factsEvery    = 5 * time.Minute
	leasesEvery   = time.Minute
	aclEvery      = time.Second
	leaseWait     = 10 * time.Second
	refreshWait   = 4 * time.Second
	firstPassWait = 10 * time.Second
)

// platformSource is pfSense's platform document (go/internal/platform, #4448). The Outpost reads the platform on its own clocks,
// and also reads the facts again before PHP's notice that the settings or the platform changed reaches Core (refresh). It answers
// Core's platform request with the document it holds, and tells Core once a changed document is in place (PlatformChanged).
type platformSource struct {
	facts       func() ([]byte, error) // the settings job's dns op
	notify      func() bool            // tells Core that the document changed; false when Core was not told
	logf        func(string, ...any)
	kick        chan struct{} // a read of the facts is asked for: kept until run takes it
	ready       chan struct{} // closed once every section has had its first pass
	unboundConf string        // the Resolver's config, whose ACL the acls section carries; "": not known. Set before run
	// the clocks, set before run
	factsEvery, leasesEvery, aclEvery, firstPassWait time.Duration

	mu     sync.Mutex
	read   chan struct{} // closed once the read for the next kick that run takes is done
	doc    platform.Document
	kea    [2]kea.Family // Kea's paths, from the facts last read: the driver's alone, never in the document
	walked platform.ACLs // the walker's last section: the acls section while the Resolver is not known to be disabled
}

func newPlatformSource(facts func() ([]byte, error), notify func() bool, logf func(string, ...any)) *platformSource {
	return &platformSource{facts: facts, notify: notify, logf: logf, kick: make(chan struct{}, 1), read: make(chan struct{}), ready: make(chan struct{}),
		factsEvery: factsEvery, leasesEvery: leasesEvery, aclEvery: aclEvery, firstPassWait: firstPassWait, doc: platform.Document{Version: platform.Version}}
}

// refresh asks for a read of the facts and returns once the document holds it, or once ctx ends; the read is done either way.
// Before the first pass it does not wait: Core reads no document yet, and is told once the read changed it.
func (p *platformSource) refresh(ctx context.Context) {
	if p == nil {
		return
	}
	p.mu.Lock()
	done := p.read
	p.mu.Unlock()
	p.ask()
	select {
	case <-p.ready:
	default:
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// ask asks for a read of the facts and returns at once; run tells Core when it changed the document.
func (p *platformSource) ask() {
	if p == nil {
		return
	}
	select {
	case p.kick <- struct{}{}:
	default: // one is pending: it has not started, so it reads after this ask
	}
}

// run keeps the document until ctx ends: a first pass (the facts, then the leases at the paths they name, and the ACL), then each on its clock,
// the leases also at once when the facts name other Kea paths. Core is told after every change, and again on the next clock while
// it could not be told. A Core that gave up waiting for the first pass asks again itself.
func (p *platformSource) run(ctx context.Context) {
	p.readFacts(false)
	p.readLeases(ctx)
	var walker *unboundacl.Walker
	if p.unboundConf != "" {
		walker = unboundacl.New(p.unboundConf, p.logf)
	}
	p.setACLs(walker)
	close(p.ready)
	facts := time.NewTicker(p.factsEvery)
	defer facts.Stop()
	leases := time.NewTicker(p.leasesEvery)
	defer leases.Stop()
	acl := time.NewTicker(p.aclEvery)
	defer acl.Stop()
	var untold bool
	for {
		var changed, moved bool
		select {
		case <-ctx.Done():
			return
		case <-facts.C:
			changed, moved = p.readFacts(walker != nil && walker.Settling())
		case <-p.kick:
			p.mu.Lock()
			done := p.read
			p.read = make(chan struct{})
			p.mu.Unlock()
			changed, moved = p.readFacts(walker != nil && walker.Settling())
			close(done)
		case <-leases.C:
			changed = p.readLeases(ctx)
		case <-acl.C:
			if walker == nil || !walker.Refresh() || walker.Settling() {
				continue // an untold Core is told again on the facts and lease clocks, not each second
			}
			if changed = p.setACLs(walker); !changed && p.resolverOff() {
				changed, moved = p.readFacts(false) // pfSense wrote a disabled Resolver's config: the admin may have enabled it (#4672)
			}
			if !changed && !moved {
				continue
			}
		}
		if moved {
			changed = p.readLeases(ctx) || changed
		}
		if changed || untold {
			untold = !p.notify()
		}
	}
}

// readFacts reads the settings job's dns op into the facts' sections, and reports whether the document changed and whether Kea's
// paths did. Facts that cannot
// be read fail their sections with a reason that names no path; the Outpost's log has the details.
func (p *platformSource) readFacts(aclSettling bool) (changed, moved bool) {
	var reply struct {
		Version int `json:"version"`
		DNS     *struct {
			dnslisten.Facts
			Kea struct {
				Socket4 string `json:"socket4"`
				Socket6 string `json:"socket6"`
				File4   string `json:"file4"`
				File6   string `json:"file6"`
			} `json:"kea"`
		} `json:"dns"`
		Firewall  platform.Firewall                   `json:"firewall"`
		Aliases   map[string][]netip.Prefix           `json:"aliases"`   // nil: they could not be read
		Schedules map[string][]platform.ScheduleRange `json:"schedules"` // nil likewise
		Error     *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	var err error
	if out, ferr := p.facts(); ferr != nil {
		p.logf("the settings job's dns op: %v", ferr)
		err = errors.New("the settings job's dns op failed")
	} else if jerr := json.Unmarshal(out, &reply); jerr != nil {
		p.logf("the settings job's dns reply: %v", jerr)
		err = errors.New("the settings job's dns reply cannot be read")
	} else if reply.Error != nil {
		p.logf("the settings job's dns op answered %s: %s", reply.Error.Code, reply.Error.Message)
		err = fmt.Errorf("the settings job answered %s", reply.Error.Code)
	} else if reply.Version != 1 {
		err = fmt.Errorf("the settings job's dns reply is version %d, not 1", reply.Version)
	} else if reply.DNS == nil {
		err = errors.New("the settings job's reply holds no dns object")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	before := p.encoded()
	var f dnslisten.Facts
	if err == nil {
		f = reply.DNS.Facts
		k := reply.DNS.Kea
		paths := [2]kea.Family{{Socket: k.Socket4, File: k.File4}, {V6: true, Socket: k.Socket6, File: k.File6}}
		for i := range paths {
			moved = moved || paths[i].Socket != p.kea[i].Socket || paths[i].File != p.kea[i].File
		}
		p.kea = paths
	}
	previousResolver := p.doc.DNS.Resolver
	p.doc.DNS.SetFacts(f, err)
	// An enablement takes effect with the newly settled ACL, even when facts arrive before the ACL settles.
	if aclSettling && previousResolver.State == platform.Loaded && !previousResolver.Enabled && p.doc.DNS.Resolver.Enabled {
		p.doc.DNS.Resolver = previousResolver
	}
	if p.doc.Firewall = reply.Firewall; err != nil {
		p.doc.Firewall = platform.Firewall{Section: platform.Fail(err)}
	} else {
		p.doc.Firewall.Section = platform.Section{State: platform.Loaded}
	}
	p.doc.Aliases = platform.Aliases{Section: given(err, reply.Aliases != nil), Aliases: reply.Aliases}
	p.doc.Schedules = platform.Schedules{Section: given(err, reply.Schedules != nil), Schedules: reply.Schedules}
	p.putACLs()
	return p.encoded() != before, moved
}

// given is the state of a section of the facts: failed with err, or when the reply is without it.
func given(err error, there bool) platform.Section {
	if err == nil && !there {
		err = errors.New("the settings job could not read them")
	}
	if err != nil {
		return platform.Fail(err)
	}
	return platform.Section{State: platform.Loaded}
}

// readLeases reads each Kea family on its own and reports whether the document changed.
func (p *platformSource) readLeases(ctx context.Context) bool {
	p.mu.Lock()
	families := p.kea
	p.mu.Unlock()
	var got [2]platform.Leases
	var wg sync.WaitGroup
	for i, f := range families {
		wg.Go(func() {
			read, cancel := context.WithTimeout(ctx, leaseWait)
			defer cancel()
			got[i] = f.Section(read)
		})
	}
	wg.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	before := p.encoded()
	p.doc.DNS.DHCP.Leases.V4, p.doc.DNS.DHCP.Leases.V6 = got[0], got[1]
	return p.encoded() != before
}

// setACLs puts the walker's last walk in the document, and reports whether the document changed. Without a Resolver config the
// section fails: Core then takes nothing over, as it never serves with an ACL it does not know.
func (p *platformSource) setACLs(w *unboundacl.Walker) bool {
	s := platform.ACLs{Section: platform.Section{State: platform.Failed, Reason: "the Resolver's config is not known"}}
	if w != nil {
		s = w.Section()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	before := p.encoded()
	p.walked = s
	p.putACLs()
	return p.encoded() != before
}

// putACLs sets the acls section: absent while the facts say the DNS Resolver is disabled, as the platform then has no Resolver
// ACL (a config left on disk is stale, a missing one is no failure); the walker's last section otherwise. Held under mu.
func (p *platformSource) putACLs() {
	if p.disabled() {
		p.doc.DNS.ACLs = platform.ACLs{Section: platform.Section{State: platform.Absent}}
		return
	}
	p.doc.DNS.ACLs = p.walked
}

// disabled is whether the facts say that the DNS Resolver is disabled; held under mu.
func (p *platformSource) disabled() bool {
	r := p.doc.DNS.Resolver
	return r.State == platform.Loaded && !r.Enabled
}

// resolverOff is disabled, under mu.
func (p *platformSource) resolverOff() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.disabled()
}

// encoded is the document as Core reads it; held under mu.
func (p *platformSource) encoded() string {
	b, _ := json.Marshal(p.doc) // plain data: it always marshals
	return string(b)
}

// answerPlatform answers Core's platform request (data-free: anything else is refused) with the document, once every section has
// had its first pass; a first pass that takes longer than firstPassWait fails the request, and Core asks again.
func answerPlatform(j link.Job, ctrl *net.UnixConn, files []*os.File, p *platformSource, logf func(string, ...any)) {
	defer ctrl.Close()
	closeAll(files)
	var a link.PlatformAnswer
	switch {
	case len(j.Args)+len(j.Env)+len(files) > 0:
		a.Err = "refused: the platform request takes no data"
	case p == nil:
		a.Err = "refused: this Outpost keeps no platform document"
	default:
		select {
		case <-p.ready:
			p.mu.Lock()
			a.Document = json.RawMessage(p.encoded())
			p.mu.Unlock()
		case <-time.After(p.firstPassWait):
			a.Err = "the platform has not been read yet"
		}
	}
	if err := link.WritePlatform(ctrl, a); err != nil {
		logf("cannot answer platform: %v", err)
	}
}

// platformChanged tells the running Core that the platform document changed. A Core that is not running reads it when it starts,
// and one that hosts no pfB-DNS has no such method.
func (s *supervisor) platformChanged() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	status, err := s.callCore(ctx, "PlatformChanged", []byte("{}"))
	if errors.Is(err, errCoreDown) {
		return true
	}
	if err == nil && status != http.StatusOK && status != http.StatusNotFound { // 404: this Core hosts no pfB-DNS
		err = fmt.Errorf("Core answered %d", status)
	}
	if err != nil {
		s.logf("cannot tell Core that the platform changed: %v", err)
	}
	return err == nil
}
