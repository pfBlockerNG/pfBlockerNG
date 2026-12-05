package dnslisten

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
// wildcard address, as Go's TCP listeners already do (issue #4303): port 53 is bound before Unbound leaves it, never after.
var reuseAddr = net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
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
