package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// fakeOutpost binds Core's listeners as the Outpost does (#4303): pfB-DNS's from adapter's settings and platform data while
// pfB-DNS serves (listeners-up until listeners-down), and the SPOA address, or the refusal set for it. It keeps each socket while
// it is wanted and hands copies of all it holds with every answer.
type fakeOutpost struct {
	t       *testing.T
	adapter *fakeAdapter // nil: no pfB-DNS

	mu          sync.Mutex
	spoa        string // the SPOA address; "" none
	spoaRefusal string // set: the SPOA address is refused with it
	serving     bool
	held        map[string][]heldSocket // by "<kind> <addr>"
	hold        chan struct{}           // each answer waits for it to close first; nil: none
	platformAsk chan struct{}           // each platform document waits for it to close first; nil: none
}

type heldSocket struct {
	kind, addr string
	f          *os.File
}

// jobs is Core's end of the fake's link, as the --jobs-fd argument Core's run takes.
func (o *fakeOutpost) jobs() string {
	o.t.Helper()
	o.held = map[string][]heldSocket{}
	o.t.Cleanup(func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.drop(nil)
	})
	core := linktest.Outpost(o.t, func(j link.Job, ctrl *net.UnixConn, _ []*os.File) link.Outcome {
		if j.Name == link.Platform {
			o.platform(ctrl)
		}
		return link.Outcome{Exit: 127, Err: "the fake Outpost runs no job"}
	}, o.answer)
	fd, err := syscall.Dup(int(core.Fd())) // Core's own, which it closes
	if err != nil {
		o.t.Fatal(err)
	}
	return strconv.Itoa(fd)
}

// platform answers the platform document as the Outpost builds it: the adapter's DNS facts, and each Kea family read from the
// control socket the facts name (kea), as the settings adapter's dns op hands it to the Outpost. A facts.fail file beside the
// facts fails the facts with its content, as a settings job that cannot answer.
func (o *fakeOutpost) platform(ctrl *net.UnixConn) {
	o.mu.Lock()
	hold := o.platformAsk
	o.mu.Unlock()
	if hold != nil {
		<-hold
	}
	var f struct {
		dnslisten.Facts
		Kea struct {
			Socket4 string `json:"socket4"`
			Socket6 string `json:"socket6"`
		} `json:"kea"`
		Firewall platform.Firewall `json:"firewall"` // its state too
	}
	d := platform.Document{Version: platform.Version}
	var raw []byte
	err := errors.New("the fake Outpost has no adapter")
	if o.adapter != nil {
		raw, err = os.ReadFile(filepath.Join(o.adapter.dir, "facts"))
		if err == nil {
			err = json.Unmarshal(raw, &f)
		}
		if why, ferr := os.ReadFile(filepath.Join(o.adapter.dir, "facts.fail")); err == nil && ferr == nil {
			err = errors.New(string(why))
		}
	}
	d.DNS.SetFacts(f.Facts, err)
	d.Firewall = f.Firewall
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d.DNS.DHCP.Leases.V4 = fakeKeaRead(ctx, f.Kea.Socket4, "lease4-get-all")
	d.DNS.DHCP.Leases.V6 = fakeKeaRead(ctx, f.Kea.Socket6, "lease6-get-all")
	b, err := json.Marshal(d)
	if err == nil && o.adapter != nil {
		b, err = withACLs(b, filepath.Join(o.adapter.dir, "acls"))
	}
	if err != nil {
		o.t.Errorf("the fake Outpost cannot write the platform document: %v", err)
		return
	}
	_ = link.WritePlatform(ctrl, link.PlatformAnswer{Document: b})
}

// withACLs is doc with the acls section the file at path holds, as the Outpost walks it from the Resolver's config; doc as it is
// without the file.
func withACLs(doc []byte, path string) ([]byte, error) {
	acls, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return doc, nil
	}
	var top, dns map[string]json.RawMessage
	if err == nil {
		err = json.Unmarshal(doc, &top)
	}
	if err == nil {
		err = json.Unmarshal(top["dns"], &dns)
	}
	if err != nil {
		return nil, err
	}
	dns["acls"] = acls
	if top["dns"], err = json.Marshal(dns); err != nil {
		return nil, err
	}
	return json.Marshal(top)
}

// fakeKeaRead is one Kea family as the Outpost reads it, from its control socket alone (Core links no Kea reader, not even in
// its tests): absent without a socket, failed when Kea cannot answer, else its active leases that name a host.
func fakeKeaRead(ctx context.Context, socket, command string) platform.Leases {
	if socket == "" {
		return platform.Leases{Section: platform.Section{State: platform.Absent}}
	}
	var reply struct {
		Result    int    `json:"result"`
		Text      string `json:"text"`
		Arguments struct {
			Leases []struct {
				IP       string `json:"ip-address"`
				Hostname string `json:"hostname"`
				State    int    `json:"state"`
				CLTT     int64  `json:"cltt"`
				ValidLft int64  `json:"valid-lft"`
			} `json:"leases"`
		} `json:"arguments"`
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err == nil {
		defer c.Close()
		dl, _ := ctx.Deadline()
		_ = c.SetDeadline(dl)
		if _, err = c.Write([]byte(`{"command":"` + command + `"}`)); err == nil {
			err = json.NewDecoder(c).Decode(&reply)
		}
	}
	if err == nil && reply.Result != 0 {
		err = errors.New("kea " + command + ": " + reply.Text)
	}
	if err != nil {
		return platform.Leases{Section: platform.Fail(err)}
	}
	out := platform.Leases{Section: platform.Section{State: platform.Loaded}}
	for _, l := range reply.Arguments.Leases {
		if l.State == 0 && l.Hostname != "" {
			out.Leases = append(out.Leases, platform.Lease{Hostname: l.Hostname, Address: l.IP, Expires: l.CLTT + l.ValidLft})
		}
	}
	return out
}

func (o *fakeOutpost) setSPOA(addr, refusal string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.spoa, o.spoaRefusal = addr, refusal
}

// holdAnswers has each answer from now on wait until release, as an Outpost does while it stops or starts Unbound. The test's
// cleanup releases them too, so that none outlives it.
func (o *fakeOutpost) holdAnswers() (release func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	hold := make(chan struct{})
	o.hold = hold
	var once sync.Once
	release = func() { once.Do(func() { close(hold) }) }
	o.t.Cleanup(release)
	return release
}

// holdPlatform has each platform document from now on wait until release, as an Outpost slow to give it. The test's cleanup
// releases it too.
func (o *fakeOutpost) holdPlatform() (release func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	hold := make(chan struct{})
	o.platformAsk = hold
	var once sync.Once
	release = func() { once.Do(func() { close(hold) }) }
	o.t.Cleanup(release)
	return release
}

func (o *fakeOutpost) answer(name string) (link.Bound, []*os.File) {
	o.mu.Lock()
	hold := o.hold
	o.mu.Unlock()
	if hold != nil {
		<-hold
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	switch name {
	case link.ListenersUp:
		o.serving = true
	case link.ListenersDown:
		o.serving = false
	}
	var wants []dnslisten.Want
	if plan := o.plan(); plan != nil {
		wants = plan.Wants()
	}
	keys := map[string]bool{}
	for _, w := range wants {
		keys[w.Key()] = true
	}
	refused := map[string]string{}
	if o.spoa != "" && o.spoaRefusal != "" {
		refused["spoa "+o.spoa] = o.spoaRefusal
	} else if o.spoa != "" {
		keys["spoa "+o.spoa] = true
	}
	o.drop(keys)
	for _, w := range wants {
		if _, ok := o.held[w.Key()]; !ok {
			if socks, err := bindDNS(w); err != nil {
				refused[w.Key()] = dnslisten.Reason(err)
			} else {
				o.held[w.Key()] = socks
			}
		}
	}
	if keys["spoa "+o.spoa] && o.held["spoa "+o.spoa] == nil {
		ln, err := net.Listen("tcp", o.spoa)
		if err != nil {
			o.t.Errorf("the fake Outpost cannot bind SPOA on %s: %v", o.spoa, err)
		} else {
			o.held["spoa "+o.spoa] = []heldSocket{socketOf("spoa", o.spoa, ln.(*net.TCPListener))}
		}
	}
	var b link.Bound
	var files []*os.File
	for _, key := range slices.Sorted(maps.Keys(o.held)) {
		for _, s := range o.held[key] {
			fd, err := dupSocket(s.f)
			if err != nil {
				o.t.Errorf("dup: %v", err)
				continue
			}
			b.Sockets = append(b.Sockets, link.Socket{Kind: s.kind, Addr: s.addr})
			files = append(files, os.NewFile(uintptr(fd), s.addr))
		}
	}
	if len(refused) > 0 {
		b.Refused = refused
	}
	return b, files
}

// drop closes every socket held whose key keep does not name.
func (o *fakeOutpost) drop(keep map[string]bool) {
	for key, socks := range o.held {
		if !keep[key] {
			for _, s := range socks {
				_ = s.f.Close()
			}
			delete(o.held, key)
		}
	}
}

// plan is what pfB-DNS listens on while it serves, from the adapter's settings and platform data; nil: nothing.
func (o *fakeOutpost) plan() *dnslisten.Plan {
	if o.adapter == nil || !o.serving {
		return nil
	}
	var r struct {
		Settings struct {
			PfbDNS dnslisten.Settings `json:"pfbdns"`
			DNS    struct {
				On bool `json:"pfbDnsEnabled"`
			} `json:"dns"`
			Maintenance struct {
				Enabled bool `json:"enabled"`
			} `json:"maintenance"`
		} `json:"settings"`
	}
	var f dnslisten.Facts
	reply, err := os.ReadFile(filepath.Join(o.adapter.dir, "reply"))
	if err == nil {
		err = json.Unmarshal(reply, &r)
	}
	facts, ferr := os.ReadFile(filepath.Join(o.adapter.dir, "facts"))
	if err == nil && ferr == nil {
		err = json.Unmarshal(facts, &f)
	}
	if err != nil || ferr != nil {
		o.t.Errorf("the fake Outpost cannot read pfB-DNS's inputs: %v %v", err, ferr)
		return nil
	}
	p, _ := dnslisten.PlanOf(dnslisten.Inputs{PfbDNS: r.Settings.PfbDNS, On: r.Settings.DNS.On, Enabled: r.Settings.Maintenance.Enabled}, &f)
	return p
}

// bindDNS binds w as the Outpost does: plain DNS as a TCP and a UDP socket on one port, DoT and DoH over TCP, DoQ over UDP.
func bindDNS(w dnslisten.Want) ([]heldSocket, error) {
	ap, err := dnslisten.BindAddr(w.Host, w.Port)
	if err != nil {
		return nil, err
	}
	addr := ap.String()
	switch w.Kind {
	case "udp+tcp":
		tcp, udp, err := dnslisten.ListenPlain(w.Host, w.Port)
		if err != nil {
			return nil, err
		}
		return []heldSocket{socketOf("tcp", addr, tcp), socketOf("udp", addr, udp)}, nil
	case "doq":
		c, err := dnslisten.ListenUDP(w.Host, w.Port)
		if err != nil {
			return nil, err
		}
		return []heldSocket{socketOf(w.Kind, addr, c)}, nil
	}
	ln, err := dnslisten.ListenTCP(w.Host, w.Port)
	if err != nil {
		return nil, err
	}
	return []heldSocket{socketOf(w.Kind, addr, ln)}, nil
}

func socketOf(kind, addr string, c interface {
	File() (*os.File, error)
	Close() error
}) heldSocket {
	f, _ := c.File()
	_ = c.Close()
	return heldSocket{kind, addr, f}
}

// dupSocket is a copy of f's descriptor. It reads the descriptor through SyscallConn: f.Fd() would put the socket in blocking
// mode, Core's copy with it.
func dupSocket(f *os.File) (int, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd, derr := -1, error(nil)
	if err := rc.Control(func(d uintptr) { fd, derr = syscall.Dup(int(d)) }); err != nil {
		return -1, err
	}
	return fd, derr
}
