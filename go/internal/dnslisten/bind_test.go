package dnslisten

import (
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"testing"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// inUse is what ListenUDP reports when another socket holds the UDP port.
func inUse() error {
	return listenError("127.0.0.1:1", &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)})
}

// failingUDP fails the first n binds with err, then binds for real; calls counts every bind.
func failingUDP(n int, err error, calls *int) func(string, int) (*net.UDPConn, error) {
	return func(host string, port int) (*net.UDPConn, error) {
		*calls++
		if *calls <= n {
			return nil, err
		}
		return ListenUDP(host, port)
	}
}

// Port 0 picks the TCP port first and asks for the same number for UDP: under load another socket may hold that number
// for UDP, and another pick is another number. A startup that failed on it would be a failure of luck, not of a setting.
func TestPortZeroIsPickedAgainWhenTheUDPSideOfItsNumberIsTaken(t *testing.T) {
	var calls int
	tcp, udp, err := listenPlainWith("127.0.0.1", 0, failingUDP(3, inUse(), &calls))
	if err != nil {
		t.Fatalf("ListenPlain on port 0 failed after %d binds: %v", calls, err)
	}
	defer tcp.Close()
	defer udp.Close()
	if calls != 4 {
		t.Fatalf("%d UDP binds, want 4: three taken, then one", calls)
	}
	if tp, up := tcp.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port; tp != up || tp == 0 {
		t.Fatalf("TCP on %d and UDP on %d, want one number for both", tp, up)
	}
}

// A port that was asked for is never exchanged for another: the same refusal comes back at once. So does any other error.
func TestAPortThatWasAskedForIsNotPickedAgain(t *testing.T) {
	for name, c := range map[string]struct {
		port int
		err  error
	}{
		"fixed port in use":          {freePort(t), inUse()},
		"port 0, another bind error": {0, listenError("127.0.0.1:1", &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.EACCES)})},
	} {
		t.Run(name, func(t *testing.T) {
			var calls int
			var tcp *net.TCPListener
			var udp *net.UDPConn
			var err error
			for port, tries := c.port, 0; ; port, tries = freePort(t), tries+1 {
				calls = 0
				tcp, udp, err = listenPlainWith("127.0.0.1", port, failingUDP(100, c.err, &calls))
				// a fixed port another process took before its real TCP bind is no case of this test: another port is
				if c.port == 0 || calls != 0 || !errors.Is(err, syscall.EADDRINUSE) || tries == 5 {
					break
				}
			}
			if err == nil {
				_ = tcp.Close()
				_ = udp.Close()
				t.Fatal("ListenPlain succeeded, want the UDP bind's error")
			}
			if calls != 1 || !errors.Is(err, errors.Unwrap(c.err)) {
				t.Fatalf("%d UDP binds and error %v, want one bind and the error it gave", calls, err)
			}
		})
	}
}

// A port 0 that is taken every time is given up on, with the error, after a few picks.
func TestPortZeroIsGivenUpOnAfterAFewPicks(t *testing.T) {
	var calls int
	tcp, udp, err := listenPlainWith("127.0.0.1", 0, failingUDP(1<<20, inUse(), &calls))
	if err == nil {
		_ = tcp.Close()
		_ = udp.Close()
		t.Fatal("ListenPlain succeeded, want the UDP bind's error")
	}
	if !errors.Is(err, syscall.EADDRINUSE) || calls != plainPicks {
		t.Fatalf("%d UDP binds and error %v, want %d binds and an address-in-use error", calls, err, plainPicks)
	}
}

// A refusal's reason is the bind's own error, and an error that does not wrap one is the reason whole; a host that is no address
// has no key.
func TestARefusalKeepsTheBindsOwnErrorAndAnUnwrappedErrorWhole(t *testing.T) {
	if got := Reason(listenError("127.0.0.1:853", errors.New("bind: address already in use"))); got != "bind: address already in use" {
		t.Errorf("wrapped: %q, want the bind's own error", got)
	}
	if got := Reason(errors.New("quic: no listener")); got != "quic: no listener" {
		t.Errorf("unwrapped: %q, want it whole", got)
	}
	if got := (Want{"doq", "::1", 853}).Key(); got != "doq [::1]:853" {
		t.Errorf("key %q, want doq [::1]:853", got)
	}
	if got := (Want{"doh", "nonsense", 443}).Key(); got != "" {
		t.Errorf("a host that is no address has key %q, want none", got)
	}
}

// Each TLS transport binds IPv6 on its own port when one is set, and IPv4 on the transport's port.
func TestIPv6TransportPortsBindIndependently(t *testing.T) {
	hosts := []string{"127.0.0.1", "::1"}
	p := &Plan{DoTListen: hosts, DoTPort: 1853, DoTPort6: 2853, DoHListen: hosts, DoHPort: 4443, DoQListen: hosts, DoQPort: 853, DoQPort6: 8853}
	want := []Want{{"dot", "127.0.0.1", 1853}, {"dot", "::1", 2853}, {"doh", "127.0.0.1", 4443}, {"doh", "::1", 4443},
		{"doq", "127.0.0.1", 853}, {"doq", "::1", 8853}}
	got := p.Wants()
	if len(got) != len(want) {
		t.Fatalf("wants %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("want %d: %v, want %v", i, got[i], want[i])
		}
	}
}

// reusingUDP is another program's UDP socket on host and port, with SO_REUSEADDR set.
func reusingUDP(t *testing.T, host string, port int) net.PacketConn {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(t.Context(), "udp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	return pc
}

// Scenario (#4740): on Linux two UDP sockets that both set SO_REUSEADDR share one address and port, and only the later one gets the
// datagrams. Given a socket that holds an address with the option set, when ListenUDP asks for the same address, then it is refused.
func TestOnLinuxAUDPAddressInUseIsRefusedWhateverItsHolderSet(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the sharing is Linux's; elsewhere the kernel refuses the same address itself")
	}
	holder := reusingUDP(t, "127.0.0.1", 0)
	defer holder.Close()
	udp, err := ListenUDP("127.0.0.1", holder.LocalAddr().(*net.UDPAddr).Port)
	if err == nil {
		_ = udp.Close()
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("ListenUDP on an address in use: %v, want it refused as in use", err)
	}
}

// Scenario (#4303): pfB-DNS binds port 53 while Unbound still holds it on the wildcard address, so the port never goes
// unanswered while the Resolver moves. Given a wildcard UDP socket on the port (Unbound's, which sets SO_REUSEADDR), when plain
// DNS binds a specific address on that port, then it gets it.
func TestPlainDNSBindsASpecificAddressBesideAWildcardHolder(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux: ListenUDP sets no SO_REUSEADDR there, where it would share an address already in use (#4740)")
	}
	port := freePort(t)
	defer reusingUDP(t, "0.0.0.0", port).Close()
	udp, err := ListenUDP("127.0.0.1", port)
	if err != nil {
		t.Fatalf("plain DNS beside the wildcard holder: %v", err)
	}
	_ = udp.Close()
}
