package dns

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// The Outpost binds pfB-DNS's sockets in production (#4303); these bind them for a test, with dnslisten's own binds.

func bindTCP(host string, port int) (*net.TCPListener, error) { return dnslisten.ListenTCP(host, port) }
func bindUDP(host string, port int) (*net.UDPConn, error)     { return dnslisten.ListenUDP(host, port) }

func bindPlain(host string, port int) (*plainListener, error) {
	tcp, udp, err := dnslisten.ListenPlain(host, port)
	if err != nil {
		return nil, err
	}
	return &plainListener{udp: udp, tcp: tcp}, nil
}

func ipFamily(proto string, ap netip.AddrPort) string {
	if ap.Addr().Is6() {
		return proto + "6"
	}
	return proto + "4"
}

// planOf is the dnslisten plan cfg's listener fields make.
func planOf(cfg config) *dnslisten.Plan {
	return &dnslisten.Plan{Port: cfg.port, Listen: cfg.listen, Listen53: cfg.listen53,
		DoTListen: cfg.dotListen, DoTListen853: cfg.dotListen853, DoHListen: cfg.dohListen, DoHListen443: cfg.dohListen443,
		DoQListen: cfg.doqListen, DoQListen853: cfg.doqListen853, DoTPort: cfg.dotPort, DoHPort: cfg.dohPort, DoQPort: cfg.doqPort,
		DoTPort6: cfg.dotPort6, DoHPort6: cfg.dohPort6, DoQPort6: cfg.doqPort6}
}

// bindWant binds w as the Outpost does: plain DNS as a TCP and a UDP socket on one port, DoT and DoH over TCP, DoQ over UDP.
func bindWant(w dnslisten.Want) ([]Socket, error) {
	sock := func(kind string, c interface {
		File() (*os.File, error)
		Close() error
	}, addr net.Addr) Socket {
		f, _ := c.File()
		_ = c.Close()
		ap, _ := netip.ParseAddrPort(addr.String())
		return Socket{Kind: kind, Addr: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), File: f}
	}
	switch w.Kind {
	case "udp+tcp":
		tcp, udp, err := dnslisten.ListenPlain(w.Host, w.Port)
		if err != nil {
			return nil, err
		}
		return []Socket{sock("tcp", tcp, tcp.Addr()), sock("udp", udp, udp.LocalAddr())}, nil
	case "doq":
		c, err := dnslisten.ListenUDP(w.Host, w.Port)
		if err != nil {
			return nil, err
		}
		return []Socket{sock(w.Kind, c, c.LocalAddr())}, nil
	}
	ln, err := dnslisten.ListenTCP(w.Host, w.Port)
	if err != nil {
		return nil, err
	}
	return []Socket{sock(w.Kind, ln, ln.Addr())}, nil
}

// bindAll binds every want, keyed refusals for those that fail.
func bindAll(wants []dnslisten.Want) ([]Socket, map[string]string) {
	var out []Socket
	refused := map[string]string{}
	for _, w := range wants {
		socks, err := bindWant(w)
		if err != nil {
			if key := w.Key(); key != "" {
				refused[key] = dnslisten.Reason(err)
			}
			continue
		}
		out = append(out, socks...)
	}
	return out, refused
}

// fileCause is the cause of a file error without the operation and the path, which the caller names.
func fileCause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// cfgBinder binds what a test's config asks for at each Up and keeps nothing: what start() takes is all there is. With a TLS
// socket among them it hands the content of the certificate file pem, read then, as the Outpost does. A test names only pem:
// startBound fills cfg in.
type cfgBinder struct {
	cfg config
	pem string
}

func (b cfgBinder) Up(context.Context) (Handed, error) {
	h := Handed{}
	h.Sockets, h.Refused = bindAll(planOf(b.cfg).Wants())
	if slices.ContainsFunc(h.Sockets, func(s Socket) bool { return s.Kind == "dot" || s.Kind == "doh" || s.Kind == "doq" }) {
		var err error
		if h.Cert, err = os.ReadFile(b.pem); err != nil {
			h.Cert, h.CertErr = nil, fmt.Sprintf("%s: cannot read: %v", b.pem, fileCause(err))
		}
	}
	return h, nil
}

func (cfgBinder) Down(context.Context) {}

// startBound is start() with a cfgBinder for cfg, unless cfg names a binder of its own.
func startBound(cfg config, logf func(format string, args ...any)) (*server, error) {
	if b, ok := cfg.binder.(cfgBinder); ok || cfg.binder == nil {
		b.cfg = cfg
		cfg.binder = b
	}
	return start(cfg, logf)
}

// heldBinder is the Outpost as the Gateway sees it: it binds wants once, hands copies of the same sockets at every Up, with the
// certificate cert holds then, and closes them at Down, which downs counts. record, when set, hears "up" and "down"; gate, when
// set, runs inside Up before it binds.
type heldBinder struct {
	wants  func() []dnslisten.Want
	record func(string)
	gate   func()

	mu      sync.Mutex
	held    []Socket
	cert    []byte
	certErr string
	downs   int
}

func (b *heldBinder) Up(context.Context) (Handed, error) {
	if b.record != nil {
		b.record("up")
	}
	if b.gate != nil {
		b.gate()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.held == nil {
		b.held, _ = bindAll(b.wants())
	}
	var out []Socket
	for _, s := range b.held {
		f, err := dupFile(s.File)
		if err == nil {
			out = append(out, Socket{Kind: s.Kind, Addr: s.Addr, File: f})
		}
	}
	return Handed{Sockets: out, Cert: b.cert, CertErr: b.certErr}, nil
}

func (b *heldBinder) Down(context.Context) {
	if b.record != nil {
		b.record("down")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.downs++
	for _, s := range b.held {
		_ = s.File.Close()
	}
	b.held = nil
}

func dupFile(f *os.File) (*os.File, error) {
	fd, err := link.FD(f) // f.Fd() would put the socket in blocking mode, the copy the gateway serves with it
	if err == nil {
		fd, err = syscall.Dup(fd)
	}
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), f.Name()), nil
}
