// Package pfbtable holds the rule for pfBlockerNG's table names, which both Outposts check before they touch a table.
package pfbtable

import (
	"net/netip"
	"strings"
)

// Family reports whether table is a pfBlockerNG table name (pfB_, then letters, digits and underscores, then _v4 or _v6;
// 31 characters at most, pf's limit, which nftables' set names also fit) and, when it is, whether it holds IPv6 addresses.
func Family(table string) (v6, ok bool) {
	name, ok := strings.CutPrefix(table, "pfB_")
	if !ok || len(table) > 31 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
		return false, false
	}
	switch {
	case strings.HasSuffix(name, "_v4"):
		return false, true
	case strings.HasSuffix(name, "_v6"):
		return true, true
	}
	return false, false
}

// IPHoleTarget reports whether table is a pfBlockerNG table name and address a plain address of its family.
func IPHoleTarget(table, address string) bool {
	v6, ok := Family(table)
	a, err := netip.ParseAddr(address)
	if !ok || err != nil || a.Zone() != "" || a.Is4In6() {
		return false
	}
	return a.Is6() == v6
}
