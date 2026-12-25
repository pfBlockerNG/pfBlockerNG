package clientpolicy

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// The reasons a Config is refused: settings checks, whose codes are part of the API (package settings, reasons.go).
var (
	withoutAliases      = reason.New("platform_without_aliases", "this platform has no aliases")
	withoutSchedules    = reason.New("platform_without_schedules", "this platform has no Schedules")
	missingAlias        = reason.New("missing_alias", "there is no Host or Network alias %q", "alias")
	missingSchedule     = reason.New("missing_schedule", "there is no Schedule %q", "schedule")
	identifiersRequired = reason.New("identifiers_required", "needs at least one IP address, network or MAC address")
	invalidIdentifier   = reason.New("invalid_identifier", "must be an IP address, a network without host bits or a MAC address, in lower case and its shortest form")
	identifierTaken     = reason.New("identifier_taken", "belongs to the User %q already", "user")
	unknownUser         = reason.New("unknown_user", "names no User")
	invalidNetwork      = reason.New("invalid_network", "must be an IP address or a network without host bits, in lower case and its shortest form")
	reservedAlias       = reason.New("reserved_alias", "must be an alias that pfBlockerNG does not make")
	baselineID          = reason.New("baseline_id", "is the ID of Baseline")
	userGroupsRequired  = reason.New("user_groups_required", "needs at least one User Group")
	unknownUserGroup    = reason.New("unknown_user_group", "names no User Group")
	emptyUserGroup      = reason.New("empty_user_group", "names a User Group without members")
	alreadyListed       = reason.New("already_listed", "is in the list already")
	nameRequired        = reason.New("name_required", "is required")
	nameTaken           = reason.New("name_taken", "is used already")
)

// Unsupported refuses what c points at on a platform that has no aliases, or no Schedules, at all.
func Unsupported(c Config, aliases, schedules bool) []FieldError {
	v := &validator{}
	for i, g := range c.Groups {
		for j := range g.Aliases {
			if !aliases {
				v.refuse(fmt.Sprintf("userGroups[%d].aliases[%d].alias", i, j), withoutAliases.With())
			}
		}
	}
	for i, p := range c.Policies {
		if p.ZTAExempt != "" && !aliases {
			v.refuse(fmt.Sprintf("policies[%d].ztaExempt", i), withoutAliases.With())
		}
		if p.Schedule != "" && !schedules {
			v.refuse(fmt.Sprintf("policies[%d].schedule", i), withoutSchedules.With())
		}
	}
	return v.errs
}

// Dangling refuses each reference after has and before has not to an alias or a Schedule that p does not have; a nil map of p is one not known.
func Dangling(before, after Config, p Platform) []FieldError {
	v := &validator{}
	type reference struct{ id, name string }
	had := map[reference]bool{}
	for _, g := range before.Groups {
		for _, alias := range g.Aliases {
			had[reference{g.ID, alias}] = true
		}
	}
	for i, g := range after.Groups {
		for j, alias := range g.Aliases {
			if _, there := p.Aliases[alias]; p.Aliases != nil && !there && !had[reference{g.ID, alias}] {
				v.refuse(fmt.Sprintf("userGroups[%d].aliases[%d].alias", i, j), missingAlias.With(alias))
			}
		}
	}
	had, exempt := map[reference]bool{}, map[reference]bool{}
	for _, policy := range before.Policies {
		had[reference{policy.ID, policy.Schedule}], exempt[reference{policy.ID, policy.ZTAExempt}] = true, true
	}
	for i, policy := range after.Policies {
		if _, there := p.Aliases[policy.ZTAExempt]; policy.ZTAExempt != "" && p.Aliases != nil && !there && !exempt[reference{policy.ID, policy.ZTAExempt}] {
			v.refuse(fmt.Sprintf("policies[%d].ztaExempt", i), missingAlias.With(policy.ZTAExempt))
		}
		if _, there := p.Schedules[policy.Schedule]; policy.Schedule != "" && p.Schedules != nil && !there && !had[reference{policy.ID, policy.Schedule}] {
			v.refuse(fmt.Sprintf("policies[%d].schedule", i), missingSchedule.With(policy.Schedule))
		}
	}
	return v.errs
}

// Validate checks what a Config alone can tell, beside what the settings hold each list to (IDs that are there and unique); an alias or a Schedule the platform does not have is one of Compile's problems.
func Validate(c Config) []FieldError {
	v := &validator{}
	users, owner := v.names(), map[string]string{}
	for i, u := range c.Users {
		at := fmt.Sprintf("users[%d]", i)
		users.add(at+".name", u.Name)
		if len(u.Identifiers) == 0 {
			v.refuse(at+".identifiers", identifiersRequired.With())
		}
		for j, id := range u.Identifiers {
			field := fmt.Sprintf("%s.identifiers[%d].identifier", at, j)
			if p, ok := parsePrefix(id); ok {
				id = p.String() // an address and its own /32 or /128 are one identifier
			} else if !isMAC(id) {
				v.refuse(field, invalidIdentifier.With())
				continue
			}
			if other, taken := owner[id]; taken {
				v.refuse(field, identifierTaken.With(other))
			}
			owner[id] = u.Name
		}
	}

	groups, filled := v.names(), map[string]bool{}
	for i, g := range c.Groups {
		at := fmt.Sprintf("userGroups[%d]", i)
		groups.add(at+".name", g.Name)
		filled[g.ID] = len(g.Users)+len(g.Networks)+len(g.Aliases) > 0
		v.each(at+".users", ".user", g.Users, func(name string) (string, *reason.Reason) {
			if !slices.ContainsFunc(c.Users, func(u User) bool { return u.Name == name }) {
				return name, unknownUser.With()
			}
			return name, nil
		})
		v.each(at+".networks", ".network", g.Networks, func(network string) (string, *reason.Reason) {
			p, ok := parsePrefix(network)
			if !ok {
				return network, invalidNetwork.With()
			}
			return p.String(), nil
		})
		v.each(at+".aliases", ".alias", g.Aliases, func(alias string) (string, *reason.Reason) {
			if alias == "" || strings.HasPrefix(alias, "pfB_") {
				return alias, reservedAlias.With()
			}
			return alias, nil
		})
	}

	policies := v.names()
	policies.seen["baseline"] = true
	for i, p := range c.Policies {
		at := fmt.Sprintf("policies[%d]", i)
		if p.ID == Baseline {
			v.refuse(at+".id", baselineID.With())
		}
		policies.add(at+".name", p.Name)
		if strings.HasPrefix(p.ZTAExempt, "pfB_") {
			v.refuse(at+".ztaExempt", reservedAlias.With())
		}
		if len(p.Groups) == 0 {
			v.refuse(at+".userGroups", userGroupsRequired.With())
		}
		v.each(at+".userGroups", ".group", p.Groups, func(id string) (string, *reason.Reason) {
			if members, known := filled[id]; !known {
				return id, unknownUserGroup.With()
			} else if !members {
				return id, emptyUserGroup.With()
			}
			return id, nil
		})
	}
	return v.errs
}

type validator struct{ errs []FieldError }

func (v *validator) refuse(field string, why *reason.Reason) {
	v.errs = append(v.errs, FieldError{field, why})
}

// each refuses a value of a list that check refuses (why), or whose key an earlier one has.
func (v *validator) each(list, field string, values []string, check func(string) (key string, why *reason.Reason)) {
	seen := map[string]bool{}
	for i, value := range values {
		key, why := check(value)
		if why == nil && seen[key] {
			why = alreadyListed.With()
		}
		if why != nil {
			v.refuse(fmt.Sprintf("%s[%d]%s", list, i, field), why)
		}
		seen[key] = true
	}
}

// names holds the names of one kind to be there and unique, whatever their case.
type names struct {
	v    *validator
	seen map[string]bool
}

func (v *validator) names() names { return names{v, map[string]bool{}} }

func (n names) add(field, name string) {
	key := strings.ToLower(strings.ToUpper(name)) // some letters have two lower-case forms
	switch {
	case name == "":
		n.v.refuse(field, nameRequired.With())
	case n.seen[key]:
		n.v.refuse(field, nameTaken.With())
	}
	n.seen[key] = true
}

// parsePrefix reads an address or a network in its canonical form; an address is its full-length prefix.
func parsePrefix(s string) (netip.Prefix, bool) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		return netip.PrefixFrom(a, a.BitLen()), err == nil && a.Zone() == "" && !a.Is4In6() && a.String() == s
	}
	p, err := netip.ParsePrefix(s)
	return p, err == nil && !p.Addr().Is4In6() && p.Masked() == p && p.String() == s
}

// isMAC is whether s is the MAC address of a device in the form aa:bb:cc:dd:ee:ff; a group address (broadcast included) is none.
func isMAC(s string) bool {
	m, err := net.ParseMAC(s)
	return err == nil && len(m) == 6 && m.String() == s && m[0]&1 == 0 && s != "00:00:00:00:00:00"
}
