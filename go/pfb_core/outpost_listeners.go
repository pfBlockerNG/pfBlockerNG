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
}

func (o *outpostListeners) Up(ctx context.Context) ([]dns.Socket, map[string]string, error) {
	return o.ask(ctx, link.ListenersUp)
}

func (o *outpostListeners) Down(ctx context.Context) {
	o.tell(ctx, link.ListenersDown, "cannot tell the Outpost that pfB-DNS stopped: %v")
}

// refresh has the SPOA listener follow the settings: at start, and after the settings changed.
func (o *outpostListeners) refresh(ctx context.Context) {
	o.tell(ctx, link.Listeners, "cannot ask the Outpost for the SPOA listener: %v")
}

// tell asks for name, logs failed when the request does, and closes pfB-DNS's sockets: only the SPOA engine takes from it.
func (o *outpostListeners) tell(ctx context.Context, name, failed string) {
	socks, _, err := o.ask(ctx, name)
	if err != nil {
		o.logf(failed, err)
	}
	for _, s := range socks {
		_ = s.File.Close()
	}
}

func (o *outpostListeners) ask(ctx context.Context, name string) ([]dns.Socket, map[string]string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	b, files, err := process.Listeners(ctx, name)
	if err != nil {
		return nil, nil, err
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
	return socks, b.Refused, nil
}

// listenersWait bounds a request for the listeners at start or after a settings change: the Outpost answers once it has bound them.
const listenersWait = time.Minute

// wrap has SettingsChanged, once it succeeded, have the SPOA listener follow the settings: the Outpost binds what they name now.
func (o *outpostListeners) wrap(methods map[string]method) {
	m := methods["SettingsChanged"]
	call := m.call
	m.call = func(ctx context.Context, params []byte) (any, error) {
		res, err := call(ctx, params)
		if err == nil {
			ask, cancel := context.WithTimeout(context.WithoutCancel(ctx), listenersWait)
			o.refresh(ask)
			cancel()
		}
		return res, err
	}
	methods["SettingsChanged"] = m
}
