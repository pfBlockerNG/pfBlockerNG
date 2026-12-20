package settings

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// MigrateBypass makes of dns's Group Policy bypass list a User Group and a first policy that bypasses all, on as the list's switch was,
// and empties the list, in one save (issue #1621). With an empty list it changes nothing, so it may run again, also after a
// save that failed: the backend may have stored that one. Nothing calls it yet: queries read the list until the decider evaluates policies (issue #1617).
func (s *Store) MigrateBypass(ctx context.Context) error {
	snap, err := s.Get([]string{"dns", "policy/clients"})
	if err != nil || !snap.Initialized {
		return err
	}
	dns, clients := snap.Projections[0].Value, snap.Projections[1].Value
	if len(items(dns, "groupPolicyBypassList")) == 0 {
		return nil
	}
	var networks []any
	seen := map[string]bool{}
	for _, entry := range texts(dns, "groupPolicyBypassList", "cidr") {
		if network := bypassNetwork(entry); !seen[network] {
			seen[network] = true
			networks = append(networks, map[string]any{"network": network})
		}
	}
	const group, policy = "user-group.migrated-dnsbl-bypass", "group-policy.dnsbl.migrated-bypass"
	groups := append(slices.Clone(clients["userGroups"].([]any)), map[string]any{"id": group, "name": "Migrated DNSBL Bypass", "networks": networks})
	policies := slices.Insert(slices.Clone(clients["policies"].([]any)), 0, any(map[string]any{"id": policy, "name": "DNSBL: Bypass all",
		"enabled": dns["groupPolicy"], "userGroups": []any{map[string]any{"group": group}}, "bypassAll": true}))
	change := map[string]map[string]json.RawMessage{"dns": {}, "policy/clients": {}}
	for _, f := range []struct {
		projection, field string
		value             any
	}{{"dns", "groupPolicy", false}, {"dns", "groupPolicyBypassList", []any{}}, {"policy/clients", "userGroups", groups}, {"policy/clients", "policies", policies}} {
		if change[f.projection][f.field], err = json.Marshal(f.value); err != nil {
			return err
		}
	}
	_, err = s.Save(ctx, snap.Revision, change)
	return err
}

// bypassNetwork is an entry that checkBypassEntry accepts as a User Group holds it: without host bits, an IPv4 address in IPv6 form as
// IPv4, and an address alone for a full-length prefix.
func bypassNetwork(entry string) string {
	address, length, prefixed := strings.Cut(entry, "/")
	a, _ := netip.ParseAddr(address)
	bits := a.BitLen()
	if prefixed {
		bits, _ = strconv.Atoi(length)
	}
	if a.Is4In6() && bits >= 96 {
		a, bits = a.Unmap(), bits-96
	}
	if bits == a.BitLen() {
		return a.String()
	}
	return netip.PrefixFrom(a, bits).Masked().String()
}
