package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// GIVEN a Core over the platform's settings file, with two deny lists in its database folder
// WHEN the platform changes the spoa projection and tells Core (SettingsChanged)
// THEN the SPOA listener answers from the lists, and from the aliases, the settings name at once, by the same Core: no flag
// and no restart (issue #4454). An alias name keeps no surrounding whitespace.
func TestSPOAListsFollowTheSettingsWithoutARestart(t *testing.T) {
	db := scratchDir(t)
	if err := os.Mkdir(filepath.Join(db, "deny"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"A_v4.txt": "198.51.100.0/24\n", "B_v4.txt": "203.0.113.0/24\n"} {
		if err := os.WriteFile(filepath.Join(db, "deny", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(scratchDir(t), "pfblockerng.json")
	replaceFile(t, file, settingsDocument(t, 1, map[string]any{"spoa": map[string]any{"enabled": false}}), 0o600)
	c := startCore(t, scratchDir(t), "--settings-file", file, "--db-dir", db)
	serves := func(when string, enabled bool, aliases []string) {
		t.Helper()
		r := c.post("GetSPOAStatus", `{}`)
		var st spoaStatusResp
		if r.status != http.StatusOK || json.Unmarshal(r.body, &st) != nil {
			t.Fatalf("%s: GetSPOAStatus = %d %s", when, r.status, r.body)
		}
		if st.Enabled != enabled || !slices.Equal(st.Aliases, aliases) {
			t.Errorf("%s: SPOA answers from the lists %t, aliases %q; want %t, %q", when, st.Enabled, st.Aliases, enabled, aliases)
		}
	}
	serves("the lists off", false, []string{})
	for i, step := range []struct {
		when    string
		values  map[string]any
		enabled bool
		aliases []string
	}{
		{"one alias", map[string]any{"enabled": true, "aliases": " pfB_B_v4 , "}, true, []string{"pfB_B_v4"}},
		{"every deny alias", map[string]any{"enabled": true, "aliases": ""}, true, []string{"pfB_A_v4", "pfB_B_v4"}},
		{"the lists off again", map[string]any{"enabled": false, "aliases": ""}, false, []string{}},
	} {
		replaceFile(t, file, settingsDocument(t, i+2, map[string]any{"spoa": step.values}), 0o600)
		if r := c.post("SettingsChanged", `{}`); r.status != http.StatusOK {
			t.Fatalf("%s: SettingsChanged = %d %s", step.when, r.status, r.body)
		}
		serves(step.when, step.enabled, step.aliases)
	}
}
