package main

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// outpostListeners is Core's end of the listeners the Outpost binds (#4303): pfB-DNS's binder (Up asks for listeners-up, Down
// for listeners-down), and the SPOA listener's source. Every answer carries all the Outpost holds: its SPOA socket goes to the
// SPOA engine, the rest to pfB-DNS. Requests go one at a time, so an older answer never replaces a newer one.
type outpostListeners struct {
	spoa *spoaEngine
	logf func(string, ...any)
	mu   sync.Mutex

	kick    chan struct{} // a settings change the SPOA listener has yet to follow
	stopRun func()        // ends follow's worker and waits for it
}

// newOutpostListeners asks for the SPOA listener at Core's start, and starts the worker that has it follow each settings change.
func newOutpostListeners(ctx context.Context, spoa *spoaEngine, logf func(string, ...any)) *outpostListeners {
	o := &outpostListeners{spoa: spoa, logf: logf, kick: make(chan struct{}, 1)}
	ask, cancel := context.WithTimeout(ctx, listenersWait)
	o.refresh(ask)
	cancel()
	ctx, end := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-o.kick:
			}
			ask, cancel := context.WithTimeout(ctx, listenersWait)
			o.refresh(ask)
			cancel()
		}
	}()
	o.stopRun = func() { end(); <-done }
	return o
}

// follow has the SPOA listener follow the settings as they are now, after the caller's answer; it never waits. Changes that come
// during a request share the one after it.
func (o *outpostListeners) follow() {
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

// stop ends the worker before the SPOA engine closes, so that no listener is handed to a closed engine.
func (o *outpostListeners) stop() { o.stopRun() }

func (o *outpostListeners) Up(ctx context.Context) (dns.Handed, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ask(ctx, link.ListenersUp)
}

func (o *outpostListeners) Down(ctx context.Context) {
	o.tell(ctx, link.ListenersDown, "cannot tell the Outpost that pfB-DNS stopped: %v")
}

// refresh has the SPOA listener follow the settings: at start, and after the settings changed.
func (o *outpostListeners) refresh(ctx context.Context) {
	o.tell(ctx, link.Listeners, "cannot ask the Outpost for the SPOA listener: %v")
}

// tell asks for name, logs failed when the request does, and closes pfB-DNS's sockets: only the SPOA engine takes from it. They are
// closed before the next request goes out: a copy still open holds its port, which the Outpost may have to bind again for it (#4478).
func (o *outpostListeners) tell(ctx context.Context, name, failed string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	h, err := o.ask(ctx, name)
	if err != nil {
		o.logf(failed, err)
	}
	for _, s := range h.Sockets {
		_ = s.File.Close()
	}
}

// ask is one request; the caller holds o.mu.
func (o *outpostListeners) ask(ctx context.Context, name string) (dns.Handed, error) {
	b, files, err := process.Listeners(ctx, name)
	if err != nil {
		return dns.Handed{}, err
	}
	if b.Err != "" {
		o.logf("the Outpost holds its listeners as they were: %s", b.Err)
	}
	var socks []dns.Socket
	var spoaFile *os.File
	spoaAddr := ""
	for i, s := range b.Sockets {
		if s.Kind == "spoa" {
			spoaFile, spoaAddr = files[i], s.Addr
			continue
		}
		socks = append(socks, dns.Socket{Kind: s.Kind, Addr: s.Addr, File: files[i]})
	}
	spoaRefused := ""
	for key, reason := range b.Refused {
		if addr, ok := strings.CutPrefix(key, "spoa "); ok {
			spoaAddr, spoaRefused = addr, reason
			delete(b.Refused, key)
		}
	}
	o.spoa.use(spoaAddr, spoaFile, spoaRefused)
	return dns.Handed{Sockets: socks, Refused: b.Refused, Cert: b.Cert, CertErr: b.CertErr}, nil
}

// listenersWait bounds a request for the listeners at start or after a settings change: the Outpost answers once it has bound them.
const listenersWait = time.Minute

// wrap has SettingsChanged, once it succeeded, have the SPOA listener follow the settings (the Outpost binds what they name now)
// after it answered: SettingsChanged answers at once, whatever the Outpost is doing. A notice that finds the settings unchanged
// asks too, so a forced one retries what the Outpost bound; a change any other read brings follows through store.Watch (#4454).
func (o *outpostListeners) wrap(methods map[string]method) {
	m := methods["SettingsChanged"]
	call := m.call
	m.call = func(ctx context.Context, params []byte) (any, error) {
		res, err := call(ctx, params)
		if err == nil {
			o.follow()
		}
		return res, err
	}
	methods["SettingsChanged"] = m
}
