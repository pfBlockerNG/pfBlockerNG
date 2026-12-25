package neighbours

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#1621, #5744): each address has its Ethernet address and its interface, without its zone. One not resolved yet is left out; a
// link-local address that a device on each of two links holds has no MAC address: a client's address does not tell which of them it is.
// One that the same device holds on two links has its MAC address and no interface.
func TestTheDeviceOfEachAddress(t *testing.T) {
	defer func(f func() ([]neighbour, error)) { table = f }(table)
	defer func(f func() (map[int]string, error)) { interfaces = f }(interfaces)
	interfaces = func() (map[int]string, error) { return map[int]string{1: "a", 2: "b", 3: "c"}, nil }
	one, two := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}
	table = func() ([]neighbour, error) {
		return []neighbour{{netip.MustParseAddr("192.0.2.7"), one, 1}, {netip.MustParseAddr("2001:db8::7"), one, 2}, {netip.MustParseAddr("192.0.2.8"), nil, 1},
			{netip.MustParseAddr("fe80::1%a"), one, 1}, {netip.MustParseAddr("fe80::1%b"), two, 2}, {netip.MustParseAddr("fe80::1%c"), one, 3},
			{netip.MustParseAddr("fe80::2%a"), two, 1}, {netip.MustParseAddr("fe80::2%b"), two, 2}}, nil
	}
	got, err := Read()
	want := map[netip.Addr]link.Neighbour{netip.MustParseAddr("192.0.2.7"): {MAC: one.String(), Interface: "a"},
		netip.MustParseAddr("2001:db8::7"): {MAC: one.String(), Interface: "b"}, netip.MustParseAddr("fe80::1"): {}, netip.MustParseAddr("fe80::2"): {MAC: two.String()}}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("Read = %v, %v, want %v", got, err, want)
	}
	table = func() ([]neighbour, error) { return nil, errors.New("no table") }
	if got, err := Read(); err == nil {
		t.Errorf("a table that cannot be read = %v, want an error", got)
	}
}
