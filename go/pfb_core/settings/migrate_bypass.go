package settings

import (
	"context"
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// MigratedBypass is the Group Policy that dns's Group Policy bypass list becomes, migratedGroup the User Group it applies to.
const (
	MigratedBypass = "group-policy.dnsbl.migrated-bypass"
	migratedGroup  = "user-group.migrated-dnsbl-bypass"
)

// MigrateBypass makes of dns's Group Policy bypass list a User Group and a first policy that bypasses all, on as the list's switch was,
// and empties the list, in one save (issue #1621). With an empty list it changes nothing, so it may run again, also after a
// save that failed: the backend may have stored that one. A list that has filled again goes into the group and the policy there are. Core
// calls it once it serves a snapshot with that policy, which the Update builds ahead (BypassMigrated): the clients never lose their bypass.
func (s *Store) MigrateBypass(ctx context.Context) error {
	revision, change, err := s.bypassChange()
	if err != nil || change == nil {
		return err
	}
	_, err = s.Save(ctx, revision, change)
	return err
}

// BypassMigrated is policy/clients as MigrateBypass will store it, nil when there is nothing to migrate.
func (s *Store) BypassMigrated() (map[string]any, error) {
	_, change, err := s.bypassChange()
	if err != nil || change == nil {
		return nil, err
	}
	if err := s.Validate(change); err != nil {
		return nil, err
	}
	now, err := s.GetClear("policy/clients")
	if err != nil {
		return nil, err
	}
	values, errs := apply(policyClientsProjection(), now, change["policy/clients"], "policy/clients")
	if errs != nil {
		return nil, &ValidationError{Fields: errs}
	}
	return values, nil
}

// bypassChange is the change that MigrateBypass saves, nil for none, and the revision it is of.
func (s *Store) bypassChange() (uint64, map[string]map[string]json.RawMessage, error) {
	snap, err := s.Get([]string{"dns", "policy/clients"})
	if err != nil || !snap.Initialized {
		return 0, nil, err
	}
	dns, clients := snap.Projections[0].Value, snap.Projections[1].Value
	if len(items(dns, "groupPolicyBypassList")) == 0 {
		return 0, nil, nil
	}
	var networks []any
	seen := map[string]bool{}
	for _, entry := range texts(dns, "groupPolicyBypassList", "cidr") {
		if network := bypassNetwork(entry); !seen[network] {
			seen[network] = true
			networks = append(networks, map[string]any{"network": network})
		}
	}
	groups, policies := slices.Clone(clients["userGroups"].([]any)), slices.Clone(clients["policies"].([]any))
	at := func(list []any, id string) int {
		return slices.IndexFunc(list, func(item any) bool { return item.(map[string]any)["id"] == id })
	}
	if i := at(groups, migratedGroup); i >= 0 {
		g := maps.Clone(groups[i].(map[string]any))
		g["networks"], groups[i] = networks, g
	} else {
		groups = append(groups, map[string]any{"id": migratedGroup, "name": "Migrated DNSBL Bypass", "networks": networks})
	}
	if i := at(policies, MigratedBypass); i >= 0 {
		p := maps.Clone(policies[i].(map[string]any))
		p["enabled"], policies[i] = dns["groupPolicy"], p
	} else {
		policies = slices.Insert(policies, 0, any(map[string]any{"id": MigratedBypass, "name": "DNSBL: Bypass all",
			"description": "Made from the bypass list of the DNSBL page. SafeSearch and No AAAA no longer apply to these clients either.",
			"enabled":     dns["groupPolicy"], "userGroups": []any{map[string]any{"group": migratedGroup}}, "bypassAll": true}))
	}
	change := map[string]map[string]json.RawMessage{"dns": {}, "policy/clients": {}}
	for _, f := range []struct {
		projection, field string
		value             any
	}{{"dns", "groupPolicy", false}, {"dns", "groupPolicyBypassList", []any{}}, {"policy/clients", "userGroups", groups}, {"policy/clients", "policies", policies}} {
		if change[f.projection][f.field], err = json.Marshal(f.value); err != nil {
			return 0, nil, err
		}
	}
	return snap.Revision, change, nil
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
