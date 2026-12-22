package settings

import (
	"context"
	"encoding/json"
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
// save that failed: the backend may have stored that one. Core
// calls it once it serves a snapshot with that policy, which the Update builds ahead (BypassMigrated): the clients never lose their bypass.
// It stores nothing when the settings, read again first, are no longer of revision, the one Core compared the served policy with.
func (s *Store) MigrateBypass(ctx context.Context, revision uint64) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.readToWrite(ctx); err != nil {
		return err
	}
	now, change, err := s.bypassChange()
	if err != nil || change == nil || now != revision { // a save since: the next Update migrates the list as it is then
		return err
	}
	_, err = s.save(ctx, change)
	return err
}

// BypassMigrated is policy/clients as MigrateBypass will store it, nil when there is nothing to migrate, and the revision it is of.
func (s *Store) BypassMigrated() (map[string]any, uint64, error) {
	revision, change, err := s.bypassChange()
	if err != nil || change == nil {
		return nil, 0, err
	}
	if err := s.Validate(change); err != nil {
		return nil, 0, err
	}
	now, err := s.GetClear("policy/clients")
	if err != nil {
		return nil, 0, err
	}
	values, errs := apply(policyClientsProjection(), now, change["policy/clients"], "policy/clients")
	if errs != nil {
		return nil, 0, &ValidationError{Fields: errs}
	}
	return values, revision, nil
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
	groups := append(slices.Clone(clients["userGroups"].([]any)), map[string]any{"id": migratedGroup, "name": freeName(clients["userGroups"], "Migrated DNSBL Bypass"), "networks": networks})
	policies := slices.Insert(slices.Clone(clients["policies"].([]any)), 0, any(map[string]any{"id": MigratedBypass, "name": freeName(clients["policies"], "DNSBL: Bypass all"),
		"description": "Made from the bypass list of the DNSBL page. SafeSearch and No AAAA no longer apply to these clients either.",
		"enabled":     dns["groupPolicy"], "userGroups": []any{map[string]any{"group": migratedGroup}}, "bypassAll": true}))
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

// freeName is name, or name and the first number from 2 on that makes it one that no item of list has, whatever its case.
func freeName(list any, name string) string {
	taken := map[string]bool{}
	for _, item := range list.([]any) {
		taken[strings.ToLower(strings.ToUpper(item.(map[string]any)["name"].(string)))] = true
	}
	free := name
	for n := 2; taken[strings.ToLower(strings.ToUpper(free))]; n++ {
		free = name + " " + strconv.Itoa(n)
	}
	return free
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
