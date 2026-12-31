package settings

import (
	"maps"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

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
	for _, feed := range items(values, "feeds") {
		id, _ := feed["id"].(string)
		if source, ok := catalog.Feeds[kind][id]; ok {
			follow(feed, source)
		}
	}
}

// follow gives feed the address and the script of the catalog's source.
func follow(feed map[string]any, source feedbundle.Source) {
	feed["preScript"] = source.Script
	if strings.Contains(source.URL, apiKeyMark) { // a URL with the placeholder is one the user fills in
		return
	}
	headers := []any{}
	for _, name := range slices.Sorted(maps.Keys(source.Headers)) {
		headers = append(headers, map[string]any{"name": name, "value": source.Headers[name]})
	}
	mirrors := make([]any, 0, len(source.Mirrors))
	for _, u := range source.Mirrors {
		mirrors = append(mirrors, map[string]any{"url": u})
	}
	maps.Copy(feed, map[string]any{"url": source.URL, "mirrors": mirrors, "credentials": "", "credential": source.Credential,
		"basicUser": source.BasicUser, "basicPassword": source.BasicPassword, "headers": headers})
}
