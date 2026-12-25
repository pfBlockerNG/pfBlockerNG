// Package neighbours reads which device holds each address on the networks this machine is on (#1621), from its kernel's ARP
// and NDP tables, for an Outpost to answer its Core.
package neighbours

import (
	"net"
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// neighbour is one entry of the kernel's ARP or NDP table; without a MAC address it is not resolved yet.
type neighbour struct {
	addr  netip.Addr
	mac   net.HardwareAddr
	iface int // the interface's index
}

// interfaces is the name of each interface by its index; only a test replaces it.
var interfaces = func() (map[int]string, error) {
	all, err := net.Interfaces()
	names := map[int]string{}
	for _, i := range all {
		names[i.Index] = i.Name
	}
	return names, err
}

// Read is the device of each address, the address without its zone. The MAC address is "" for one that two devices hold, a link-local
// address on two links, as nothing tells which of them a client is; the interface is "" for one that is held on two.
func Read() (map[netip.Addr]link.Neighbour, error) {
	entries, err := table()
	if err != nil {
		return nil, err
	}
	names, err := interfaces()
	if err != nil {
		return nil, err
	}
	return holders(entries, names), nil
}

func holders(entries []neighbour, names map[int]string) map[netip.Addr]link.Neighbour {
	out := map[netip.Addr]link.Neighbour{}
	for _, e := range entries {
		if len(e.mac) != 6 {
			continue
		}
		addr, is := e.addr.WithZone(""), link.Neighbour{MAC: e.mac.String(), Interface: names[e.iface]}
		if held, found := out[addr]; found { // what differs is not told, and a third entry does not bring it back
			if held.MAC != is.MAC {
				is.MAC = ""
			}
			if held.Interface != is.Interface {
				is.Interface = ""
			}
		}
		out[addr] = is
	}
	return out
}
