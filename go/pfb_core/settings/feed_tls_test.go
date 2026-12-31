package settings

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Scenario (issue #6582): a store of the version before loads with each feed on Flex as an enabled one with the two settings that Flex stood for, in every
// type, and the next save stores these alone. A feed with a credential set, for which Flex did nothing, gets neither.
func TestOpenMakesTwoSettingsOfTheStateFlex(t *testing.T) {
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		for more, want := range map[string]struct {
			state     string
			skip, old bool
		}{
			`,"state":"flex"`:                                {"enabled", true, true},
			`,"state":"flex","credential":""`:                {"enabled", true, true},
			`,"state":"flex","credential":"acme"`:            {"enabled", false, false},
			`,"state":"hold"`:                                {"hold", false, false},
			`,"state":"hold","allowOldTls":true`:             {"hold", false, true},
			`,"state":"flex","skipCertificateCheck":false`:   {"enabled", false, true},
			`,"state":"enabled","skipCertificateCheck":true`: {"enabled", true, false},
			``: {"enabled", false, false},
		} {
			dir := writeStore(t, `{"format":1,"revision":5,"projections":{"feeds/`+kind+`":{"values":{"feeds":[`+feedJSON(feedA, "A", aURL+more)+`]}}}}`)
			for _, when := range []string{"loaded", "saved and loaded again"} {
				st, err := Open(dir, Production())
				if err != nil {
					t.Fatalf("%s%s, %s: %v", kind, more, when, err)
				}
				got := items(projection(t, get(t, st), "feeds/"+kind).Value, "feeds")[0]
				if got["state"] != want.state || got["skipCertificateCheck"] != want.skip || got["allowOldTls"] != want.old {
					t.Errorf("%s%s, %s: reads as %s, want %+v", kind, more, when, jsonOf(t, got), want)
				}
				if _, err := st.Save(t.Context(), changes(t, `{"policy/dnsbl": {"top1m": true}}`)); err != nil {
					t.Fatal(err)
				}
				if raw, err := os.ReadFile(filepath.Join(dir, storeFile)); err != nil || strings.Contains(string(raw), `"flex"`) {
					t.Fatalf("%s%s, %s: the saved store still has flex (%v): %s", kind, more, when, err, raw)
				}
			}
		}
	}
}

// Scenario (issue #6582): flex is converted in the settings in force alone. A document that brings it is refused, not given both settings.
func TestADocumentThatBringsTheStateFlexIsRefused(t *testing.T) {
	document := func(more string) map[string]map[string]json.RawMessage {
		return changes(t, `{"feeds/ipv4": {"feeds": [`+feedJSON(feedA, "A", aURL+more)+`]}}`)
	}
	for inForce, refused := range map[string]bool{"": true, `,"state":"flex"`: false} {
		errs, _, _ := Check(Production(), document(`,"state":"flex"`), document(inForce))
		if got := len(errs) == 1 && errs[0].Field == "feeds/ipv4.feeds[0].state"; got != refused || !refused && errs != nil {
			t.Errorf("flex over %q: %v, want it refused %t", inForce, errs, refused)
		}
	}
}
