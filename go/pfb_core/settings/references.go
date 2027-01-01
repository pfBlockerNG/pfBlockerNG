package settings

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// CheckReferences is Check, which also refuses what a load and a save take and an Update finds only when it runs a feed (#4549): a
// credential set that does not exist or lacks a value the feed asks for, and, with hasScript, a list script that it says does not
// exist for that kind of group (ipv4, ipv6 or dnsbl) and slot (pre or post). It refuses an LAPI URL the CrowdSec bouncer would not start with
// too (#6816). Like the checks of a change, it looks once every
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
		errs := slices.Concat(checkCredentialReferences(before, after), checkLAPIURL(before, after))
		if hasScript != nil {
			errs = append(errs, checkScriptReferences(after, hasScript)...)
		}
		return errs
	})
}

var feedKinds = []string{"ipv4", "ipv6", "dnsbl"}

// credentialGap is a credential set a feed that is on names and that does not exist (field ""), or a field of it without a usable value.
type credentialGap struct{ kind, header, set, field string }

// feedOn is a feed that an Update runs, or an entry that has list scripts as a feed does, and its place in the projection.
type feedOn struct {
	path, name string
	feed       map[string]any
}

// feedsOn are the feeds of feeds/<kind> that are on, in a group that is on: those of the groups, or shared ones that a group uses
// (issue #6119).
func feedsOn(values map[string]map[string]any, kind string) []feedOn {
	var out []feedOn
	used := map[string]bool{}
	for i, g := range items(values["feeds/"+kind], "groups") {
		if g["action"] == "Disabled" {
			continue
		}
		for j, feed := range items(g, "feeds") {
			if feed["state"] != "disabled" {
				out = append(out, feedOn{fmt.Sprintf("feeds/%s.groups[%d].feeds[%d]", kind, i, j), feed["header"].(string), feed})
			}
		}
		for j, entry := range items(g, "entries") {
			switch ref := entry["ref"].(string); {
			case entry["enabled"] != true:
			case entry["kind"] == "feed":
				used[ref] = true
			case entry["kind"] != "category": // a country or an AS number
				out = append(out, feedOn{fmt.Sprintf("feeds/%s.groups[%d].entries[%d]", kind, i, j), ref, entry})
			}
		}
	}
	for i, feed := range items(values["feeds/"+kind], "feeds") {
		if id := feed["id"].(string); used[id] {
			out = append(out, feedOn{fmt.Sprintf("feeds/%s.feeds[%d]", kind, i), id, feed})
		}
	}
	return out
}

// credentialGaps are the gaps of a feed of kind that is on.
func credentialGaps(values map[string]map[string]any, kind string, on feedOn) []credentialGap {
	set, _ := on.feed["credential"].(string)
	if set == "" {
		return nil
	}
	gap := credentialGap{kind: kind, header: on.name, set: set}
	for _, s := range items(values["credentials"], "sets") {
		if s["id"] != set {
			continue
		}
		held := map[string]string{}
		for _, v := range items(s, "values") {
			held[v["name"].(string)] = v["value"].(string)
		}
		_, missing := feedcred.Render(credentialTemplate(on.feed), held)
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
		for _, on := range feedsOn(before, kind) {
			had = append(had, credentialGaps(before, kind, on)...)
		}
	}
	var errs []FieldError
	for _, kind := range feedKinds {
		for _, on := range feedsOn(after, kind) {
			var fields []string
			for _, gap := range credentialGaps(after, kind, on) {
				if !slices.Contains(had, gap) {
					fields = append(fields, gap.field)
				}
			}
			switch {
			case fields == nil:
			case fields[0] == "":
				errs = append(errs, at(on.path+".credential", unknownCredentialSet.With(on.feed["credential"])))
			default:
				errs = append(errs, at(on.path+".credential", credentialLacksFields.With(on.feed["credential"], fields)))
			}
		}
	}
	return errs
}

// checkLAPIURL refuses an LAPI URL that the bouncer, which is on, does not take or never reaches, unless it was on with that one in the settings in force.
func checkLAPIURL(before, after map[string]map[string]any) []FieldError {
	was, is := before["crowdsec"], after["crowdsec"]
	url, _ := is["lapiUrl"].(string)
	if is["enabled"] != true || crowdsec.ReachableURL(url) || was["enabled"] == true && was["lapiUrl"] == url {
		return nil
	}
	return []FieldError{at("crowdsec.lapiUrl", invalidHTTPURL.With())}
}

// checkScriptReferences refuses a list script that does not exist, for a feed that is on, in a group that is on. The settings
// in force are no excuse: which scripts there were then is not known.
func checkScriptReferences(values map[string]map[string]any, hasScript func(name, kind, slot string) bool) []FieldError {
	var errs []FieldError
	for _, kind := range feedKinds {
		for _, on := range feedsOn(values, kind) {
			for _, slot := range []string{"pre", "post"} {
				// "0" is no name either, as an Update reads it
				if name := on.feed[slot+"Script"].(string); name != "" && name != "0" && !hasScript(name, kind, slot) {
					errs = append(errs, at(on.path+"."+slot+"Script", unknownListScript.With(name)))
				}
			}
		}
	}
	return errs
}
