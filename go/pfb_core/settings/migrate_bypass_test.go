package settings

import (
	"errors"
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
		ahead, _, err := st.BypassMigrated()
		if err != nil || len(held(t, st, "dns")["groupPolicyBypassList"].([]any)) == 0 {
			t.Fatalf("what the migration will store: %v", err)
		}
		if err := st.MigrateBypass(t.Context(), st.revision); err != nil {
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
		if again, _, err := st.BypassMigrated(); again != nil || err != nil {
			t.Errorf("there is more to migrate: %v, %v", again, err)
		}
		if err := st.MigrateBypass(t.Context(), st.revision); err != nil || st.revision != revision {
			t.Errorf("a second run: %v, revision %d, want %d", err, st.revision, revision)
		}
	}
}

// An empty list creates nothing, whatever its switch, and a store without settings yet has none to migrate.
func TestAnEmptyBypassListCreatesNothing(t *testing.T) {
	st := bypassStore(t, `{"dns": {"groupPolicy": true}}`)
	revision := st.revision
	if err := st.MigrateBypass(t.Context(), st.revision); err != nil || st.revision != revision || len(items(held(t, st, "policy/clients"), "policies")) > 0 {
		t.Errorf("%v, revision %d, want %d", err, st.revision, revision)
	}
	empty, err := Open(t.TempDir(), Production())
	if err != nil {
		t.Fatal(err)
	}
	if err := empty.MigrateBypass(t.Context(), empty.revision); err != nil {
		t.Error(err)
	}
}

// What cannot be stored changes nothing and is reported: here the group's ID is taken.
func TestAMigrationThatIsRefusedChangesNothing(t *testing.T) {
	st := bypassStore(t, `{"dns": {"groupPolicy": true, "groupPolicyBypassList": [{"cidr": "192.0.2.1"}]},
		"policy/clients": {"userGroups": [{"id": "user-group.migrated-dnsbl-bypass", "name": "Mine"}]}}`)
	revision := st.revision
	var invalid *ValidationError
	if err := st.MigrateBypass(t.Context(), st.revision); !errors.As(err, &invalid) {
		t.Errorf("not refused: %v", err)
	}
	if clients, _, err := st.BypassMigrated(); clients != nil || !errors.As(err, &invalid) {
		t.Errorf("the Update is given %v, %v", clients, err)
	}
	if st.revision != revision || len(held(t, st, "dns")["groupPolicyBypassList"].([]any)) != 1 {
		t.Error("the refused migration changed the settings")
	}
}

// Scenario (#1617): the administrator named a User Group and a policy as the migration names its own. The migration takes the
// next free names, and is not refused on every Update.
func TestAMigrationTakesFreeNames(t *testing.T) {
	st := bypassStore(t, `{"dns": {"groupPolicy": true, "groupPolicyBypassList": [{"cidr": "192.0.2.1"}]},
		"policy/clients": {"userGroups": [{"id": "mine", "name": "migrated dnsbl bypass", "networks": [{"network": "198.51.100.0/24"}]},
			{"id": "mine.2", "name": "Migrated DNSBL Bypass 2", "networks": [{"network": "198.51.100.0/24"}]}],
			"policies": [{"id": "p", "name": "DNSBL: Bypass All", "userGroups": [{"group": "mine"}], "deny": [{"domain": "a.example"}]}]}}`)
	if err := st.MigrateBypass(t.Context(), st.revision); err != nil {
		t.Fatal(err)
	}
	clients := held(t, st, "policy/clients")
	if g, p := items(clients, "userGroups")[2], items(clients, "policies")[0]; g["name"] != "Migrated DNSBL Bypass 3" || p["name"] != "DNSBL: Bypass all 2" {
		t.Errorf("the group %q, the policy %q", g["name"], p["name"])
	}
}

// Scenario (#1617): Core compared the served policy with the migration of one revision, and a save changes the bypass list before the
// migration is stored. Nothing is stored: the list stays, and the next Update migrates it as it is then.
func TestAMigrationOfAnOlderRevisionStoresNothing(t *testing.T) {
	st := bypassStore(t, `{"dns": {"groupPolicy": true, "groupPolicyBypassList": [{"cidr": "192.0.2.1"}]}}`)
	_, compared, err := st.BypassMigrated()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(t.Context(), st.revision, changes(t, `{"dns": {"groupPolicyBypassList": [{"cidr": "192.0.2.1"}, {"cidr": "192.0.2.2"}]}}`)); err != nil {
		t.Fatal(err)
	}
	revision := st.revision
	if err := st.MigrateBypass(t.Context(), compared); err != nil || st.revision != revision {
		t.Errorf("%v: revision %d, want %d", err, st.revision, revision)
	}
	if n := len(held(t, st, "dns")["groupPolicyBypassList"].([]any)); n != 2 {
		t.Errorf("the list holds %d entries, want both", n)
	}
}
