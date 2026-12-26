package settings

import (
	"maps"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

// catalogFields are a feed's fields that name a feed of the feeds catalog (issue #5692): its ID, and whether the source and the
// pre-process script are the catalog's. The feed's own source and script stay beside them, for a catalog without that ID.
func catalogFields() []Field {
	return []Field{
		{Name: "catalogFeed", Type: TypeString, Default: "", Pattern: `^[a-z0-9_]{0,64}$`},
		{Name: "catalogSource", Type: TypeBool, Default: false},
		{Name: "catalogScript", Type: TypeBool, Default: false},
	}
}

// fromCatalog changes the values of projection id, which must be a copy, to what an Update runs with the feeds catalog: the value of a
// renamed field by each of its names, as a stored set and a stored feed may use any of them, and for each feed what it takes from the
// catalog. A feed whose ID the catalog does not have keeps its own.
func fromCatalog(id string, values map[string]any, catalog feedbundle.Catalog) {
	if id == "credentials" {
		sets, _ := values["sets"].([]any)
		byEachName(sets, catalog.Renamed)
		return
	}
	kind, ok := strings.CutPrefix(id, "feeds/")
	if !ok {
		return
	}
	for _, group := range items(values, "groups") {
		for _, feed := range items(group, "entries") {
			id, _ := feed["catalogFeed"].(string)
			source, ok := catalog.Feeds[kind][id]
			if !ok {
				continue
			}
			if feed["catalogScript"] == true {
				feed["preScript"] = source.Script
			}
			// a URL with the placeholder is one the user fills in
			if feed["catalogSource"] != true || slices.Contains(formatsWithoutSet, feed["format"]) || strings.Contains(source.URL, apiKeyMark) {
				continue
			}
			headers := []any{}
			for _, name := range slices.Sorted(maps.Keys(source.Headers)) {
				headers = append(headers, map[string]any{"name": name, "value": source.Headers[name]})
			}
			maps.Copy(feed, map[string]any{"url": source.URL, "credentials": "", "credential": source.Credential,
				"basicUser": source.BasicUser, "basicPassword": source.BasicPassword, "headers": headers})
		}
	}
}
