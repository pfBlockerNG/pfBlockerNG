package neighbours

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"testing"
)

// Scenario (#1621): each address has its Ethernet address, without its zone. One not resolved yet is left out; a
// link-local address that a device on each of two links holds has "": a client's address does not tell which of them it is.
func TestTheMACAddressOfEachAddress(t *testing.T) {
	defer func(f func() ([]neighbour, error)) { table = f }(table)
	one, two := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}
	table = func() ([]neighbour, error) {
		return []neighbour{{netip.MustParseAddr("192.0.2.7"), one}, {netip.MustParseAddr("2001:db8::7"), one}, {netip.MustParseAddr("192.0.2.8"), nil},
			{netip.MustParseAddr("fe80::1%a"), one}, {netip.MustParseAddr("fe80::1%b"), two}, {netip.MustParseAddr("fe80::1%c"), one},
			{netip.MustParseAddr("fe80::2%a"), two}, {netip.MustParseAddr("fe80::2%b"), two}}, nil
	}
	got, err := Read()
	want := map[netip.Addr]string{netip.MustParseAddr("192.0.2.7"): one.String(), netip.MustParseAddr("2001:db8::7"): one.String(),
		netip.MustParseAddr("fe80::1"): "", netip.MustParseAddr("fe80::2"): two.String()}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("Read = %v, %v, want %v", got, err, want)
	}
	table = func() ([]neighbour, error) { return nil, errors.New("no table") }
	if got, err := Read(); err == nil {
		t.Errorf("a table that cannot be read = %v, want an error", got)
	}
}
