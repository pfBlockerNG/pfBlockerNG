package apply

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Member is how Core publishes one row of an ip-set or ip-aggregate of family ("ipv4" or "ipv6"): one address or one prefix
// of the family, in one spelling per network, what netip.Prefix.Masked() prints (a bare address for a host, address/length
// without host bits for a prefix). A row that is not one address or prefix of the family (a range, a netmask, a host name, a
// zone, white space) is refused, and so is one the address guard refuses: today's rule of pfb_sanitize_ipaddr() and
// pfb_sanitize_ipaddr_v6() (pfblockerng.inc, issue #1922), judged on the network pf loads, so an IPv4 network whose first
// octet is 0, the IPv6 network ::, and a prefix length of 0 are left out. A prefix length with leading zeros (/024), which
// today's parser publishes and pf reads as decimal, is its decimal number (/24): pfctl takes the length with strtonum(), which
// is decimal (FreeBSD sbin/pfctl/pfctl_parser.c host(), checked on main and releng/14.2 in the review of #4185), so /024 is
// /24, not octal. The caller files an issue for a refused row.
func Member(row, family string) (string, error) {
	p, err := Network(row, family)
	if err != nil {
		return "", err
	}
	return Spell(p), nil
}

// Spell is a network in the spelling Core publishes.
func Spell(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// Unpublished reports whether row is a network of the family that the address guard refuses. Most rows are told by their text.
func Unpublished(row, family string) bool {
	addr, bits, cut := strings.Cut(row, "/")
	if addr == "" || addr[0] != '0' && addr[0] != ':' {
		// any other first octet or group takes a short length to be masked to 0
		if n, err := strconv.Atoi(bits); !cut || err != nil || n > 15 {
			return false
		}
	}
	p, err := parse(row, family)
	return err == nil && guarded(p)
}

// guarded is the address guard: no such network is ever published.
func guarded(p netip.Prefix) bool {
	a := p.Addr() // a prefix length of 0 masks to 0.0.0.0 or ::
	return a.Is4() && a.As4()[0] == 0 || a.IsUnspecified()
}

// Network is the network of a row, without host bits, that Member spells.
func Network(row, family string) (netip.Prefix, error) {
	p, err := parse(row, family)
	if err == nil && guarded(p) {
		return netip.Prefix{}, fmt.Errorf("%+q is refused by the address guard: 0.x, :: and a prefix length of 0 are never published", row)
	}
	return p, err
}

// parse reads a row as one address or prefix of the family and drops its host bits.
func parse(row, family string) (netip.Prefix, error) {
	var p netip.Prefix
	if addr, bits, ok := strings.Cut(row, "/"); ok {
		if bits != "" && strings.Trim(bits, "0123456789") == "" {
			bits = strings.TrimLeft(bits[:len(bits)-1], "0") + bits[len(bits)-1:] // the last digit stays: /00 is /0
		}
		var err error
		if p, err = netip.ParsePrefix(addr + "/" + bits); err != nil {
			return netip.Prefix{}, fmt.Errorf("%+q is not one address or prefix", row)
		}
	} else {
		a, err := netip.ParseAddr(row)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%+q is not one address or prefix", row)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4() != (family == "ipv4") || (family != "ipv4" && family != "ipv6") {
		return netip.Prefix{}, fmt.Errorf("%+q is not of the family %+q", row, family)
	}
	return p.Masked(), nil
}
