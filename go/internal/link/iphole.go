package link

import (
	"net/netip"
	"strings"
)

// IPHoleTarget reports whether table is a pfBlockerNG table name (pfB_, then letters, digits and underscores, then _v4 or
// _v6; 31 characters at most, pf's limit) and address a plain address of its family: what the iphole job takes.
func IPHoleTarget(table, address string) bool {
	name, ok := strings.CutPrefix(table, "pfB_")
	a, err := netip.ParseAddr(address)
	if !ok || len(table) > 31 || err != nil || a.Zone() != "" || a.Is4In6() || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
		return false
	}
	return a.Is4() && strings.HasSuffix(name, "_v4") || a.Is6() && strings.HasSuffix(name, "_v6")
}
