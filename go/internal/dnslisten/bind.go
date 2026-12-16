package dnslisten

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"syscall"
)

// Want is one listener a Plan asks for: plain DNS ("udp+tcp", a UDP socket and a TCP one), or dot, doh or doq, on Host:Port.
type Want struct {
	Kind string
	Host string
	Port int
}

// Key names w as pfB-DNS's status does: "<kind> <addr:port>"; "" for a host that is no IP address.
func (w Want) Key() string {
	ap, err := BindAddr(w.Host, w.Port)
	if err != nil {
		return ""
	}
	return w.Kind + " " + ap.String()
}

// Standard ports: plain DNS on the package's VIPs, DoT and DoQ on them, DoH where its port is 443.
const (
	port53  = 53
	port443 = 443
	port853 = 853
)

// Wants are the listeners p asks for, each once, in the order pfB-DNS has always bound them.
func (p *Plan) Wants() []Want {
	var out []Want
	add := func(kind string, hosts []string, port func(host string) int) {
		for _, h := range hosts {
			w := Want{kind, h, port(h)}
			k := w.Key()
			if !slices.ContainsFunc(out, func(o Want) bool { return o.Key() == k && (k != "" || o == w) }) {
				out = append(out, w)
			}
		}
	}
	fixed := func(port int) func(string) int { return func(string) int { return port } }
	family := func(port, port6 int) func(string) int {
		return func(host string) int {
			if a, err := netip.ParseAddr(host); err == nil && a.Is6() && !a.Is4In6() && port6 != 0 {
				return port6
			}
			return port
		}
	}
	add("udp+tcp", p.Listen, fixed(p.Port))
	add("udp+tcp", p.Listen53, fixed(port53))
	add("dot", p.DoTListen, family(p.DoTPort, p.DoTPort6))
	add("dot", p.DoTListen853, fixed(port853))
	add("doh", p.DoHListen, family(p.DoHPort, p.DoHPort6))
	add("doh", p.DoHListen443, fixed(port443))
	add("doq", p.DoQListen, family(p.DoQPort, p.DoQPort6))
	add("doq", p.DoQListen853, fixed(port853))
	return out
}

// Bind is one socket to bind: its kind (udp and tcp, plain DNS; dot, doh, doq), its address HOST:PORT, and the bind itself.
type Bind struct {
	Kind, Addr string
	Open       func() (*os.File, error)
}

// Key names b: "<kind> <addr>", each half of plain DNS apart.
func (b Bind) Key() string { return b.Kind + " " + b.Addr }

// Binds are the sockets p asks for, in the order of Wants; an address that cannot be one is logged and left out.
func (p *Plan) Binds(logf func(string, ...any)) []Bind {
	var out []Bind
	for _, w := range p.Wants() {
		ap, err := BindAddr(w.Host, w.Port)
		if err != nil {
			logf("%v", err)
			continue
		}
		addr := ap.String()
		switch w.Kind {
		case "udp+tcp":
			// one bind makes both: they share the port, and are bound and closed together
			var pair [2]*os.File
			var pairErr error
			bindPair := func(i int) func() (*os.File, error) {
				return func() (*os.File, error) {
					if pair[i] == nil && pairErr == nil {
						tcp, udp, err := ListenPlain(w.Host, w.Port)
						if pairErr = err; err == nil {
							pair[0], pairErr = SocketFile(tcp)
							if pairErr != nil {
								_ = udp.Close()
							} else if pair[1], pairErr = SocketFile(udp); pairErr != nil {
								_ = pair[0].Close()
								pair[0] = nil
							}
						}
					}
					return pair[i], pairErr
				}
			}
			out = append(out, Bind{"tcp", addr, bindPair(0)}, Bind{"udp", addr, bindPair(1)})
		case "doq":
			out = append(out, Bind{w.Kind, addr, func() (*os.File, error) {
				c, err := ListenUDP(w.Host, w.Port)
				if err != nil {
					return nil, err
				}
				return SocketFile(c)
			}})
		default:
			out = append(out, Bind{w.Kind, addr, func() (*os.File, error) {
				ln, err := ListenTCP(w.Host, w.Port)
				if err != nil {
					return nil, err
				}
				return SocketFile(ln)
			}})
		}
	}
	return out
}

// SocketFile is a bound socket as a file of its own; the socket itself is closed.
func SocketFile(c interface {
	File() (*os.File, error)
	Close() error
}) (*os.File, error) {
	f, err := c.File()
	_ = c.Close()
	return f, err
}

// MaxPEM bounds the certificate file: a chain of a few certificates and a key are a few KiB.
const MaxPEM = 64 << 10

// ReadPEM is the content of the certificate file at path (the chain, then the key), read now, or why there is none.
func ReadPEM(path string) ([]byte, string) {
	f, err := os.Open(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, fmt.Sprintf("%s: cannot read: %v", path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxPEM+1))
	switch {
	case err != nil:
		return nil, fmt.Sprintf("%s: cannot read: %v", path, err)
	case len(raw) > MaxPEM:
		return nil, fmt.Sprintf("%s: larger than %d bytes", path, MaxPEM)
	}
	return raw, ""
}

// BindAddr checks host (an IP address) and port; an IPv4-mapped IPv6 host binds as IPv4.
func BindAddr(host string, port int) (netip.AddrPort, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil || port < 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("cannot listen on %s: not an IP address and port", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}

func family(proto string, ap netip.AddrPort) string {
	if ap.Addr().Is6() {
		return proto + "6"
	}
	return proto + "4"
}

// ListenTCP binds host on port; port 0 picks one.
func ListenTCP(host string, port int) (*net.TCPListener, error) {
	ap, err := BindAddr(host, port)
	if err != nil {
		return nil, err
	}
	tcp, err := net.ListenTCP(family("tcp", ap), net.TCPAddrFromAddrPort(ap))
	if err != nil {
		return nil, listenError(net.JoinHostPort(host, strconv.Itoa(port)), err)
	}
	return tcp, nil
}

// reuseAddr lets a UDP bind of a specific address succeed while another socket (Unbound, before it moves) holds the port on the
// wildcard address, as Go's TCP listeners already do (issue #4303): port 53 is bound before Unbound leaves it, never after. Not on
// Linux, where two UDP sockets that both set it share even one address and port, and one of them gets no datagram (#4740).
var reuseAddr = net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
	if runtime.GOOS == "linux" {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return serr
}}

// ListenUDP binds host on port; port 0 picks one.
func ListenUDP(host string, port int) (*net.UDPConn, error) {
	ap, err := BindAddr(host, port)
	if err != nil {
		return nil, err
	}
	pc, err := reuseAddr.ListenPacket(context.Background(), family("udp", ap), ap.String())
	if err != nil {
		return nil, listenError(net.JoinHostPort(host, strconv.Itoa(port)), err)
	}
	return pc.(*net.UDPConn), nil
}

// plainPicks is how many port numbers ListenPlain tries for port 0 before it gives up.
const plainPicks = 8

// ListenPlain binds host on port for plain DNS, TCP first and UDP on the port TCP got, so port 0 picks one for both. Another
// socket may hold TCP's number for UDP: a new pick is a new number, up to plainPicks of them. A port that was asked for is not
// exchanged for another, and no other error is retried.
func ListenPlain(host string, port int) (*net.TCPListener, *net.UDPConn, error) {
	return listenPlainWith(host, port, ListenUDP)
}

// listenPlainWith is ListenPlain with the UDP bind a test replaces.
func listenPlainWith(host string, port int, listenUDP func(host string, port int) (*net.UDPConn, error)) (*net.TCPListener, *net.UDPConn, error) {
	for pick := 1; ; pick++ {
		tcp, err := ListenTCP(host, port)
		if err != nil {
			return nil, nil, err
		}
		udp, err := listenUDP(host, int(tcp.Addr().(*net.TCPAddr).AddrPort().Port()))
		if err == nil {
			return tcp, udp, nil
		}
		_ = tcp.Close()
		if port != 0 || pick == plainPicks || !errors.Is(err, syscall.EADDRINUSE) {
			return nil, nil, err
		}
	}
}

// Reason is why a bind was refused, as pfB-DNS's status shows it: the system's error, without the address.
func Reason(err error) string {
	if inner := errors.Unwrap(err); inner != nil {
		return inner.Error()
	}
	return err.Error()
}

func listenError(hostport string, err error) error {
	var op *net.OpError
	if errors.As(err, &op) {
		err = op.Err
	}
	return fmt.Errorf("cannot listen on %s: %w", hostport, err)
}
