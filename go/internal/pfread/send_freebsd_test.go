package pfread_test

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Scenario (#5138): the smoke test needs a connection that comes in from the WAN over IPv6, where the test network has no host that can
// open one. On the pfSense box this puts one TCP SYN into the interface as if it arrived there: bpf hands a frame that is written with
// BIOCFEEDBACK to the interface's input as well. PFB_SEND_IN holds the interface, the source and the destination; elsewhere it skips.
func TestSendIn(t *testing.T) {
	args := strings.Fields(os.Getenv("PFB_SEND_IN"))
	if len(args) != 3 {
		t.Skip("PFB_SEND_IN is not set: this puts a packet into an interface of the host")
	}
	iface, err := net.InterfaceByName(args[0])
	if err != nil {
		t.Fatal(err)
	}
	src, dst := netip.MustParseAddrPort(args[1]), netip.MustParseAddrPort(args[2])
	fd, err := syscall.Open("/dev/bpf", syscall.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetBpfInterface(fd, iface.Name); err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCFEEDBACK, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := syscall.Write(fd, syn6(iface.HardwareAddr, src, dst)); err != nil {
		t.Fatal(err)
	}
}

// syn6 is the Ethernet frame of a TCP SYN over IPv6.
func syn6(mac net.HardwareAddr, src, dst netip.AddrPort) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], 5138)
	tcp[12], tcp[13] = 5<<4, 0x02 // five words of header, SYN
	binary.BigEndian.PutUint16(tcp[14:], 65535)

	addrs := append(src.Addr().AsSlice(), dst.Addr().AsSlice()...)
	sum := uint32(len(tcp) + unix.IPPROTO_TCP)
	for _, part := range [][]byte{addrs, tcp} {
		for i := 0; i < len(part); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(part[i:]))
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(tcp[16:], ^uint16(sum))

	frame := append([]byte{}, mac...)
	frame = append(frame, 0x02, 0, 0, 0x51, 0x38, 0, 0x86, 0xdd)                  // a source of its own, and the type: IPv6
	frame = append(frame, 0x60, 0, 0, 0, 0, byte(len(tcp)), unix.IPPROTO_TCP, 64) // the hop limit last
	return append(append(frame, addrs...), tcp...)
}
