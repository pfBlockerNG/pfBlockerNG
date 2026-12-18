//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// The kernel's numbers of linux/netfilter/nfnetlink_log.h that golang.org/x/sys lacks.
const (
	nfulnlMsgPacket = 0
	nfulnlMsgConfig = 1

	nfulaTimestamp     = 3
	nfulaIfindexIndev  = 4
	nfulaIfindexOutdev = 5
	nfulaPayload       = 9
	nfulaPrefix        = 10
	nfulaSeq           = 12

	nfulaCfgCmd      = 1
	nfulaCfgMode     = 2
	nfulaCfgFlags    = 6
	nfulnlCfgCmdBind = 1
	nfulnlCopyPacket = 2
	nfulnlCfgFSeq    = 1

	sizeofNfgenmsg = 4
	sizeofNlattr   = 4
	nlaTypeMask    = 0x3fff // linux/netlink.h
)

// logged is what a message of the group says of one packet.
type logged struct {
	prefix   string
	in, out  uint32    // the interfaces' indexes; 0: none
	when     time.Time // zero: the kernel gave no time
	seq      uint32
	numbered bool
	packet   []byte // from its IP header on, as much as the kernel copied
}

// readLogged reads a message's attributes, as far as they are whole.
func readLogged(b []byte) (l logged) {
	for len(b) >= sizeofNlattr {
		size := int(binary.NativeEndian.Uint16(b))
		if size < sizeofNlattr || size > len(b) {
			break
		}
		value := b[sizeofNlattr:size]
		switch kind := binary.NativeEndian.Uint16(b[2:]) & nlaTypeMask; {
		case kind == nfulaPrefix:
			text, _, _ := bytes.Cut(value, []byte{0})
			l.prefix = string(text)
		case kind == nfulaPayload:
			l.packet = value
		case kind == nfulaTimestamp && len(value) >= 16:
			if sec := binary.BigEndian.Uint64(value); sec != 0 {
				l.when = time.Unix(int64(sec), int64(binary.BigEndian.Uint64(value[8:]))*1000).UTC()
			}
		case kind == nfulaIfindexIndev && len(value) >= 4:
			l.in = binary.BigEndian.Uint32(value)
		case kind == nfulaIfindexOutdev && len(value) >= 4:
			l.out = binary.BigEndian.Uint32(value)
		case kind == nfulaSeq && len(value) >= 4:
			l.seq, l.numbered = binary.BigEndian.Uint32(value), true
		}
		b = b[min(len(b), aligned(size)):]
	}
	return l
}

// aligned is n rounded up to netlink's alignment.
func aligned(n int) int { return (n + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1) }

// ruleEvent starts the event of a packet that a rule with this prefix logged: `pfB <action> <list> <side> <id>`.
func ruleEvent(prefix string) (firewall.Event, error) {
	w := strings.Split(prefix, " ")
	if len(w) != 5 || w[0] != "pfB" {
		return firewall.Event{}, errors.New(`it is not "pfB <action> <list> <side> <id>"`)
	}
	return firewall.Event{Action: firewall.Action(w[1]), Rule: firewall.Rule{List: w[2], Side: firewall.Side(w[3]), ID: w[4]}}, nil
}

// readPacket adds to e what the packet b shows. b is what a stranger sent, and may be cut anywhere: without whole addresses e
// gets none, which its Check refuses, and what does not follow them whole, or is in an earlier fragment, is left out.
func readPacket(e *firewall.Event, b []byte) {
	var number uint8
	var rest []byte // the upper protocol's header; nil: not shown
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		number = b[9]
		e.Source, e.Destination = netip.AddrFrom4([4]byte(b[12:])), netip.AddrFrom4([4]byte(b[16:]))
		if header := int(b[0]&15) * 4; header >= 20 && header <= len(b) && binary.BigEndian.Uint16(b[6:])&0x1fff == 0 {
			rest = b[header:]
		}
	case len(b) >= 40 && b[0]>>4 == 6:
		e.Source, e.Destination = netip.AddrFrom16([16]byte(b[8:])), netip.AddrFrom16([16]byte(b[24:]))
		number, rest = upperProtocol(b[6], b[40:])
	default:
		return
	}
	e.Protocol = firewall.Protocol{Number: number, Name: protocolName(number)}
	switch number {
	case unix.IPPROTO_TCP, unix.IPPROTO_UDP, unix.IPPROTO_DCCP, unix.IPPROTO_SCTP, unix.IPPROTO_UDPLITE:
		if len(rest) >= 4 {
			e.Ports = &firewall.Ports{Source: binary.BigEndian.Uint16(rest), Destination: binary.BigEndian.Uint16(rest[2:])}
		}
		if number == firewall.TCP && len(rest) >= 14 {
			e.TCPFlags = tcpFlags(rest[13])
		}
	case unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6:
		e.Detail = icmpDetail(number, rest)
	}
}

// upperProtocol follows an IPv6 packet's extension headers, the ones the kernel follows (ipv6_ext_hdr), to the protocol they
// carry and its header, nil when the packet does not show it. A packet that shows less than the first 8 bytes of an extension
// header has that header's own number.
func upperProtocol(next uint8, b []byte) (uint8, []byte) {
	for {
		var size int
		switch {
		case len(b) < 8:
			return next, b
		case next == unix.IPPROTO_HOPOPTS || next == unix.IPPROTO_ROUTING || next == unix.IPPROTO_DSTOPTS:
			size = (int(b[1]) + 1) * 8
		case next == unix.IPPROTO_AH:
			size = (int(b[1]) + 2) * 4
		case next == unix.IPPROTO_FRAGMENT && binary.BigEndian.Uint16(b[2:])&0xfff8 != 0:
			return b[0], nil // a later fragment: the upper header is in the first
		case next == unix.IPPROTO_FRAGMENT:
			size = 8
		default:
			return next, b
		}
		next = b[0]
		if size > len(b) {
			return next, nil
		}
		b = b[size:]
	}
}

// protocolNames are IANA's names in small letters, but for icmpv6 and ospf. Core and the reports know icmp, icmpv6 and tcp by them.
var protocolNames = map[uint8]string{0: "hopopt", 1: "icmp", 2: "igmp", 4: "ipv4", 6: "tcp", 17: "udp", 33: "dccp", 41: "ipv6", 43: "ipv6-route",
	44: "ipv6-frag", 47: "gre", 50: "esp", 51: "ah", 58: "icmpv6", 59: "ipv6-nonxt", 60: "ipv6-opts", 88: "eigrp", 89: "ospf",
	103: "pim", 112: "vrrp", 132: "sctp", 136: "udplite"}

// protocolName is a protocol's name, or its number for one that has none here.
func protocolName(number uint8) string {
	if name := protocolNames[number]; name != "" {
		return name
	}
	return strconv.Itoa(int(number))
}

// tcpFlags are the flags' letters in pf's order, as SA.
func tcpFlags(flags uint8) string {
	var s strings.Builder
	for i, letter := range "FSRPAUEC" {
		if flags>>i&1 != 0 {
			s.WriteRune(letter)
		}
	}
	return s.String()
}

// icmpDetail is an echo's request or reply and its id, as pfSense's filter log has them, and any other message's type and code.
func icmpDetail(number uint8, b []byte) []string {
	if len(b) < 2 {
		return nil
	}
	word := ""
	switch {
	case number == unix.IPPROTO_ICMP && b[0] == 8 || number == unix.IPPROTO_ICMPV6 && b[0] == 128:
		word = "request"
	case number == unix.IPPROTO_ICMP && b[0] == 0 || number == unix.IPPROTO_ICMPV6 && b[0] == 129:
		word = "reply"
	default:
		return []string{fmt.Sprintf("type%d", b[0]), fmt.Sprintf("code%d", b[1])}
	}
	if len(b) < 6 {
		return []string{word}
	}
	return []string{word, strconv.Itoa(int(binary.BigEndian.Uint16(b[4:])))}
}
