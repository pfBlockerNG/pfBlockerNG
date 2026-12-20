// Package neighbours reads which MAC address holds each address on the networks this machine is on (#1621), from its kernel's ARP
// and NDP tables, for an Outpost to answer its Core.
package neighbours

import (
	"net"
	"net/netip"
)

// neighbour is one entry of the kernel's ARP or NDP table; without a MAC address it is not resolved yet.
type neighbour struct {
	addr netip.Addr
	mac  net.HardwareAddr
}

// Read is the Ethernet address of each address, without its zone, in lower case with colons: "" for one that two devices hold, a
// link-local address on two links, as nothing tells which of them a client is.
func Read() (map[netip.Addr]string, error) {
	entries, err := table()
	if err != nil {
		return nil, err
	}
	return macs(entries), nil
}

func macs(entries []neighbour) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, e := range entries {
		if len(e.mac) != 6 {
			continue
		}
		addr, mac := e.addr.WithZone(""), e.mac.String()
		if held, found := out[addr]; found && held != mac {
			mac = "" // a third entry does not bring the address back
		}
		out[addr] = mac
	}
	return out
}
