package settings

import "github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"

const (
	clientName       = `^[^\p{C}<>"]{1,128}$`
	clientNameOrNone = `^[^\p{C}<>"]{0,128}$`
)

// policyClientsProjection is settings/policy/clients (issue #1621): the Users, the User Groups, and which policies apply to which groups
// and when, in their order. clientpolicy has its rules. A User is named by its name, as are the platform's aliases and Schedules; a
// group and a policy by IDs that stay when the name changes. A label is what to call an alias or a Schedule whose name is an ID. tests/core/fixtures/settings_policy_clients_parity.json is the parity fixture.
func policyClientsProjection() Projection {
	const name, nameOrNone, id = clientName, clientNameOrNone, `^[A-Za-z0-9._-]{1,128}$`
	text := func(field, pattern string) Field {
		return Field{Name: field, Type: TypeString, Default: "", Pattern: pattern}
	}
	refs := func(list, field string) Field { return stringList(list, field, name) }
	return Projection{ID: "policy/clients", Fields: []Field{
		{Name: "users", Type: TypeList, Default: []any{}, Key: "name", Items: []Field{
			text("name", name), text("description", printable), refs("identifiers", "identifier")}},
		{Name: "userGroups", Type: TypeList, Default: []any{}, Key: "id", Items: []Field{
			text("id", id), text("name", name), text("description", printable),
			refs("users", "user"), refs("networks", "network"),
			{Name: "aliases", Type: TypeList, Default: []any{}, Key: "alias", Items: []Field{text("alias", name), text("label", nameOrNone)}}}},
		{Name: "policies", Type: TypeList, Default: []any{}, Key: "id", Check: checkPolicyContent, Upgrade: splitLogging, Retired: []string{"permit", "deny", "permitRegex", "denyRegex", "regex", "noAaaaList"}, Items: append([]Field{
			text("id", id), text("name", name), text("description", printable),
			{Name: "enabled", Type: TypeBool, Default: false}, refs("userGroups", "group"),
			text("schedule", nameOrNone), text("scheduleLabel", nameOrNone),
			{Name: "bypassAll", Type: TypeBool, Default: false}}, policyContentFields()...)}, // Retired: #6162, #6168
		refs("policyOnlyGroups", "group"), // the DNSBL groups that serve only the policies that name them: Baseline, which has every other one, leaves them out
	}, Check: func(values map[string]any) []FieldError {
		return ClientErrors(clientpolicy.Validate(ClientPolicies(values)))
	}}
}

// ClientErrors is clientpolicy's refusals as field errors of policy/clients.
func ClientErrors(refused []clientpolicy.FieldError) []FieldError {
	var errs []FieldError
	for _, e := range refused {
		errs = append(errs, at(e.Field, e.Reason))
	}
	return errs
}

// ClientPolicies is the value of the projection policy/clients as clientpolicy takes it.
func ClientPolicies(values map[string]any) clientpolicy.Config {
	var c clientpolicy.Config
	for _, u := range items(values, "users") {
		c.Users = append(c.Users, clientpolicy.User{Name: u["name"].(string), Identifiers: texts(u, "identifiers", "identifier")})
	}
	for _, g := range items(values, "userGroups") {
		labels := map[string]string{}
		for _, a := range items(g, "aliases") {
			if label := a["label"].(string); label != "" {
				labels[a["alias"].(string)] = label
			}
		}
		c.Groups = append(c.Groups, clientpolicy.Group{ID: g["id"].(string), Name: g["name"].(string),
			Users: texts(g, "users", "user"), Networks: texts(g, "networks", "network"), Aliases: texts(g, "aliases", "alias"), AliasLabels: labels})
	}
	for _, p := range items(values, "policies") {
		mode := p["ztaMode"].(string)
		if mode == FallThrough {
			mode = ""
		}
		c.Policies = append(c.Policies, clientpolicy.Policy{ID: p["id"].(string), Name: p["name"].(string), Enabled: p["enabled"].(bool),
			Groups: texts(p, "userGroups", "group"), Schedule: p["schedule"].(string), ScheduleLabel: p["scheduleLabel"].(string),
			DNSBLGroups: texts(p, "dnsblGroups", "group"), ZTAMode: mode, ZTAExempt: p["ztaExempt"].(string)})
	}
	return c
}

func items(values map[string]any, list string) []map[string]any {
	var out []map[string]any
	held, _ := values[list].([]any)
	for _, item := range held {
		out = append(out, item.(map[string]any))
	}
	return out
}

func texts(values map[string]any, list, field string) []string {
	var out []string
	for _, item := range items(values, list) {
		out = append(out, item[field].(string))
	}
	return out
}
