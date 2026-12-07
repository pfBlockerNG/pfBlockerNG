package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/kea"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// The platform document's clocks (#4448): the settings job's DNS facts, and Kea's leases, each read bounded by leaseWait.
var (
	factsEvery  = 5 * time.Minute
	leasesEvery = time.Minute
	leaseWait   = 10 * time.Second
)

// platformSource is pfSense's platform document (go/internal/platform, #4448). The Outpost reads the platform on its own clocks,
// and also reads the facts again when PHP tells Core the settings or the platform changed (refresh). It answers Core's platform
// request with the document it holds, and tells Core once a changed document is in place (PlatformChanged).
type platformSource struct {
	facts  func() ([]byte, error) // the settings job's dns op
	notify func()                 // tells Core that the document changed
	kick   chan struct{}          // a read of the facts is asked for
	ready  chan struct{}          // closed once every section has had its first pass

	mu  sync.Mutex
	doc platform.Document
	kea [2]kea.Family // Kea's paths, from the facts last read: the driver's alone, never in the document
}

func newPlatformSource(facts func() ([]byte, error), notify func()) *platformSource {
	return &platformSource{facts: facts, notify: notify, kick: make(chan struct{}, 1), ready: make(chan struct{}),
		doc: platform.Document{Version: platform.Version}}
}

// refresh asks for a read of the facts; it never waits.
func (p *platformSource) refresh() {
	if p == nil {
		return
	}
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// run keeps the document until ctx ends: a first pass (the facts, then the leases at the paths they name), then each on its clock,
// Core told after every change. A Core that gave up waiting for the first pass asks again itself.
func (p *platformSource) run(ctx context.Context) {
	p.readFacts()
	p.readLeases(ctx)
	close(p.ready)
	facts := time.NewTicker(factsEvery)
	defer facts.Stop()
	leases := time.NewTicker(leasesEvery)
	defer leases.Stop()
	for {
		var changed bool
		select {
		case <-ctx.Done():
			return
		case <-facts.C:
			changed = p.readFacts()
		case <-p.kick:
			changed = p.readFacts()
		case <-leases.C:
			changed = p.readLeases(ctx)
		}
		if changed {
			p.notify()
		}
	}
}

// readFacts reads the settings job's dns op into the facts' sections, failed with the reason when it cannot, and reports whether
// the document changed.
func (p *platformSource) readFacts() bool {
	var reply struct {
		DNS *struct {
			dnslisten.Facts
			Kea struct {
				Socket4 string `json:"socket4"`
				Socket6 string `json:"socket6"`
				File4   string `json:"file4"`
				File6   string `json:"file6"`
			} `json:"kea"`
		} `json:"dns"`
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	out, err := p.facts()
	if err == nil {
		err = json.Unmarshal(out, &reply)
	}
	switch {
	case err != nil:
	case reply.Error != nil:
		err = fmt.Errorf("the settings job answered %s: %s", reply.Error.Code, reply.Error.Message)
	case reply.DNS == nil:
		err = errors.New("the settings job's reply holds no dns object")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	before := p.encoded()
	var f dnslisten.Facts
	if err == nil {
		f = reply.DNS.Facts
		k := reply.DNS.Kea
		p.kea = [2]kea.Family{{Socket: k.Socket4, File: k.File4}, {V6: true, Socket: k.Socket6, File: k.File6}}
	}
	p.doc.DNS.SetFacts(f, err)
	return p.encoded() != before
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

// encoded is the document as Core reads it; held under mu.
func (p *platformSource) encoded() string {
	b, _ := json.Marshal(p.doc) // plain data: it always marshals
	return string(b)
}

// answerPlatform answers Core's platform request (data-free: anything else is refused) with the document, once every section has
// had its first pass.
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
		<-p.ready
		p.mu.Lock()
		a.Document = json.RawMessage(p.encoded())
		p.mu.Unlock()
	}
	if err := link.WritePlatform(ctrl, a); err != nil {
		logf("cannot answer platform: %v", err)
	}
}

// platformChanged tells the running Core that the platform document changed. A Core that is not running reads it when it starts.
func (s *supervisor) platformChanged() {
	l := s.link.Load()
	if l == nil {
		return
	}
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return link.Dial(l, uint32(os.Getuid())) }}}
	resp, err := c.Post("http://pfb-core/v1/PlatformChanged", "application/json", strings.NewReader("{}"))
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("Core answered %s", resp.Status)
		}
	}
	if err != nil {
		s.logf("cannot tell Core that the platform changed: %v", err)
	}
}
