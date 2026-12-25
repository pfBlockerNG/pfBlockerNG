package neighbours

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// table reads the kernel's ARP and NDP tables, as ip neigh does; it needs no privilege, only AF_NETLINK sockets. Only a test replaces it.
var table = func() ([]neighbour, error) {
	var out []neighbour
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		raw, err := syscall.NetlinkRIB(unix.RTM_GETNEIGH, family)
		if err != nil {
			return nil, fmt.Errorf("netlink: %w", err)
		}
		messages, err := syscall.ParseNetlinkMessage(raw)
		if err != nil {
			return nil, fmt.Errorf("netlink: %w", err)
		}
		for _, m := range messages {
			if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < unix.SizeofNdMsg {
				continue
			}
			n := neighbour{iface: int(int32(binary.NativeEndian.Uint32(m.Data[4:])))} // ndm_ifindex
			for b := m.Data[unix.SizeofNdMsg:]; len(b) >= unix.SizeofRtAttr; {
				size := int(binary.NativeEndian.Uint16(b))
				if size < unix.SizeofRtAttr || size > len(b) {
					break
				}
				switch value := b[unix.SizeofRtAttr:size]; binary.NativeEndian.Uint16(b[2:]) {
				case unix.NDA_DST:
					n.addr, _ = netip.AddrFromSlice(value)
				case unix.NDA_LLADDR:
					n.mac = net.HardwareAddr(value)
				}
				b = b[min((size+unix.RTA_ALIGNTO-1)&^(unix.RTA_ALIGNTO-1), len(b)):]
			}
			if n.addr.IsValid() {
				out = append(out, n)
			}
		}
	}
	return out, nil
}
