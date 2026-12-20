package settings

import (
	"errors"
	"strings"
	"testing"
)

// bypassStore holds the bypass list and its switch, and what a policy/clients change adds.
func bypassStore(t *testing.T, change string) *Store {
	t.Helper()
	st, _ := initialized(t)
	if _, err := st.Save(t.Context(), 1, changes(t, change)); err != nil {
		t.Fatal(err)
	}
	return st
}

func held(t *testing.T, st *Store, projection string) map[string]any {
	t.Helper()
	values, err := st.GetClear(projection)
	if err != nil {
		t.Fatal(err)
	}
	return values
}

// Issue #1621: the bypass list becomes a User Group and a first policy that bypasses all, on as the old switch was. Each entry keeps its
// meaning in its canonical form, once. The old list is emptied in the same save, so that a second run changes nothing.
func TestTheBypassListBecomesAPolicy(t *testing.T) {
	for _, on := range []string{"true", "false"} {
		st := bypassStore(t, `{"dns": {"groupPolicy": `+on+`, "groupPolicyBypassList": [{"cidr": "192.0.2.77/24"}, {"cidr": "192.0.2.0/024"},
			{"cidr": "198.51.100.7/32"}, {"cidr": "198.51.100.7"}, {"cidr": "2001:db8:0::1"}, {"cidr": "2001:db8::ff/64"}, {"cidr": "::ffff:203.0.113.9"}]},
			"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "203.0.113.0/24"}]}],
				"policies": [{"id": "p", "name": "P", "userGroups": [{"group": "g"}], "deny": [{"domain": "a.example"}]}]}}`)
		ahead, err := st.BypassMigrated()
		if err != nil || len(held(t, st, "dns")["groupPolicyBypassList"].([]any)) == 0 {
			t.Fatalf("what the migration will store: %v", err)
		}
		if err := st.MigrateBypass(t.Context()); err != nil {
			t.Fatal(err)
		}
		dns, clients := held(t, st, "dns"), held(t, st, "policy/clients")
		if dns["groupPolicy"] != false || len(dns["groupPolicyBypassList"].([]any)) != 0 {
			t.Errorf("the old settings stay: %v, %v", dns["groupPolicy"], dns["groupPolicyBypassList"])
		}
		groups, policies := items(clients, "userGroups"), items(clients, "policies")
		if len(groups) != 2 || len(policies) != 2 || policies[1]["id"] != "p" {
			t.Fatalf("%d groups, policies %v", len(groups), policies)
		}
		g, p := groups[1], policies[0]
		if g["name"] != "Migrated DNSBL Bypass" || jsonOf(t, texts(g, "networks", "network")) !=
			`["192.0.2.0/24","198.51.100.7","2001:db8::1","2001:db8::/64","203.0.113.9"]` {
			t.Errorf("the group %v", g)
		}
		if p["name"] != "DNSBL: Bypass all" || p["bypassAll"] != true || p["enabled"] != (on == "true") || p["schedule"] != "" ||
			jsonOf(t, texts(p, "userGroups", "group")) != jsonOf(t, []any{g["id"]}) {
			t.Errorf("with the switch %s the policy is %v", on, p)
		}
		if p["description"] == "" || jsonOf(t, ahead) != jsonOf(t, clients) {
			t.Errorf("the Update builds %s, the migration stores %s", jsonOf(t, ahead), jsonOf(t, clients))
		}
		revision := st.revision
		if again, err := st.BypassMigrated(); again != nil || err != nil {
			t.Errorf("there is more to migrate: %v, %v", again, err)
		}
		if err := st.MigrateBypass(t.Context()); err != nil || st.revision != revision {
			t.Errorf("a second run: %v, revision %d, want %d", err, st.revision, revision)
		}
	}
}

// A list that fills again, as a sync from an earlier version does, replaces the group's networks and leaves the rest as the administrator made it.
func TestAListThatIsBackUpdatesItsPolicy(t *testing.T) {
	st := bypassStore(t, `{"dns": {"groupPolicy": true, "groupPolicyBypassList": [{"cidr": "192.0.2.1"}]}}`)
	if err := st.MigrateBypass(t.Context()); err != nil {
		t.Fatal(err)
	}
	groups := held(t, st, "policy/clients")["userGroups"].([]any)
	if _, err := st.Save(t.Context(), st.revision, changes(t, `{"policy/clients": {"userGroups": `+strings.Replace(jsonOf(t, groups), "Migrated DNSBL Bypass", "Servers", 1)+`,
		"policies": [{"id": "p", "name": "P", "userGroups": [{"group": "user-group.migrated-dnsbl-bypass"}], "deny": [{"domain": "a.example"}]},
			{"id": "group-policy.dnsbl.migrated-bypass", "name": "Servers", "enabled": false, "userGroups": [{"group": "user-group.migrated-dnsbl-bypass"}], "bypassAll": true}]},
		"dns": {"groupPolicy": true, "groupPolicyBypassList": [{"cidr": "192.0.2.2"}]}}`)); err != nil {
		t.Fatal(err)
	}
	if err := st.MigrateBypass(t.Context()); err != nil {
		t.Fatal(err)
	}
	clients := held(t, st, "policy/clients")
	g, p := items(clients, "userGroups"), items(clients, "policies")
	if len(g) != 1 || g[0]["name"] != "Servers" || jsonOf(t, texts(g[0], "networks", "network")) != `["192.0.2.2"]` {
		t.Errorf("the groups %v", g)
	}
	if len(p) != 2 || p[0]["id"] != "p" || p[1]["name"] != "Servers" || p[1]["enabled"] != true {
		t.Errorf("the policies %v", p)
	}
}

// An empty list creates nothing, whatever its switch, and a store without settings yet has none to migrate.
func TestAnEmptyBypassListCreatesNothing(t *testing.T) {
	st := bypassStore(t, `{"dns": {"groupPolicy": true}}`)
	revision := st.revision
	if err := st.MigrateBypass(t.Context()); err != nil || st.revision != revision || len(items(held(t, st, "policy/clients"), "policies")) > 0 {
		t.Errorf("%v, revision %d, want %d", err, st.revision, revision)
	}
	empty, err := Open(t.TempDir(), Production())
	if err != nil {
		t.Fatal(err)
	}
	if err := empty.MigrateBypass(t.Context()); err != nil {
		t.Error(err)
	}
}

// What cannot be stored changes nothing and is reported: here the group's name is taken.
func TestAMigrationThatIsRefusedChangesNothing(t *testing.T) {
	st := bypassStore(t, `{"dns": {"groupPolicy": true, "groupPolicyBypassList": [{"cidr": "192.0.2.1"}]},
		"policy/clients": {"userGroups": [{"id": "mine", "name": "migrated dnsbl bypass"}]}}`)
	revision := st.revision
	var invalid *ValidationError
	if err := st.MigrateBypass(t.Context()); !errors.As(err, &invalid) {
		t.Errorf("not refused: %v", err)
	}
	if clients, err := st.BypassMigrated(); clients != nil || !errors.As(err, &invalid) {
		t.Errorf("the Update is given %v, %v", clients, err)
	}
	if st.revision != revision || len(held(t, st, "dns")["groupPolicyBypassList"].([]any)) != 1 {
		t.Error("the refused migration changed the settings")
	}
}
