package settings

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// CheckReferences is Check, which also refuses what a load and a save take and an Update finds only when it runs a feed (#4549): a
// credential set that does not exist or lacks a value the feed asks for, and, with hasScript, a list script that it says does not
// exist for that kind of group (ipv4, ipv6 or dnsbl) and slot (pre or post). Like the checks of a change, it looks once every
// field is valid on its own. The settings are looked at as an Update runs them with the feeds catalog (UseCatalog).
func CheckReferences(schema Schema, projections, current map[string]map[string]json.RawMessage, catalog feedbundle.Catalog,
	hasScript func(name, kind, slot string) bool) (
	errs []FieldError, faults []*reason.Reason, values map[string]map[string]any) {
	return check(schema, projections, current, func(before, after map[string]map[string]any) []FieldError {
		for _, values := range []map[string]map[string]any{before, after} {
			for id := range values {
				fromCatalog(id, values[id], catalog)
			}
		}
		errs := checkCredentialReferences(before, after)
		if hasScript != nil {
			errs = append(errs, checkScriptReferences(after, hasScript)...)
		}
		return errs
	})
}

var feedKinds = []string{"ipv4", "ipv6", "dnsbl"}

// credentialGap is a credential set a feed that is on names and that does not exist (field ""), or a field of it without a usable value.
type credentialGap struct{ kind, header, set, field string }

// credentialGaps are the gaps of a feed of kind, in a group that is on.
func credentialGaps(values map[string]map[string]any, kind string, feed map[string]any) []credentialGap {
	set := feed["credential"].(string)
	if set == "" || feed["state"] == "disabled" {
		return nil
	}
	gap := credentialGap{kind: kind, header: feed["header"].(string), set: set}
	for _, s := range items(values["credentials"], "sets") {
		if s["id"] != set {
			continue
		}
		held := map[string]string{}
		for _, v := range items(s, "values") {
			held[v["name"].(string)] = v["value"].(string)
		}
		_, missing := feedcred.Render(credentialTemplate(feed), held)
		var gaps []credentialGap
		for _, gap.field = range missing {
			gaps = append(gaps, gap)
		}
		return gaps
	}
	return []credentialGap{gap}
}

// checkCredentialReferences refuses the credentials an Update would stop a feed for (credential_missing). A gap the feed had before is
// no reason to refuse: Core runs with such settings, and the Update reports it.
func checkCredentialReferences(before, after map[string]map[string]any) []FieldError {
	var had []credentialGap
	for _, kind := range feedKinds {
		for _, g := range items(before["feeds/"+kind], "groups") {
			for _, feed := range items(g, "entries") {
				if g["action"] != "Disabled" {
					had = append(had, credentialGaps(before, kind, feed)...)
				}
			}
		}
	}
	var errs []FieldError
	for _, kind := range feedKinds {
		for i, g := range items(after["feeds/"+kind], "groups") {
			if g["action"] == "Disabled" {
				continue
			}
			for j, feed := range items(g, "entries") {
				var fields []string
				for _, gap := range credentialGaps(after, kind, feed) {
					if !slices.Contains(had, gap) {
						fields = append(fields, gap.field)
					}
				}
				path := fmt.Sprintf("feeds/%s.groups[%d].entries[%d].credential", kind, i, j)
				switch {
				case fields == nil:
				case fields[0] == "":
					errs = append(errs, at(path, unknownCredentialSet.With(feed["credential"])))
				default:
					errs = append(errs, at(path, credentialLacksFields.With(feed["credential"], fields)))
				}
			}
		}
	}
	return errs
}

// checkScriptReferences refuses a list script that does not exist, for a feed that is on, in a group that is on. The settings
// in force are no excuse: which scripts there were then is not known.
func checkScriptReferences(values map[string]map[string]any, hasScript func(name, kind, slot string) bool) []FieldError {
	var errs []FieldError
	for _, kind := range feedKinds {
		for i, g := range items(values["feeds/"+kind], "groups") {
			if g["action"] == "Disabled" {
				continue
			}
			for j, feed := range items(g, "entries") {
				if feed["state"] == "disabled" {
					continue
				}
				for _, slot := range []string{"pre", "post"} {
					// "0" is no name either, as an Update reads it
					if name := feed[slot+"Script"].(string); name != "" && name != "0" && !hasScript(name, kind, slot) {
						errs = append(errs, at(fmt.Sprintf("feeds/%s.groups[%d].entries[%d].%sScript", kind, i, j, slot), unknownListScript.With(name)))
					}
				}
			}
		}
	}
	return errs
}
