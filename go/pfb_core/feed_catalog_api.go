package main

import (
	"context"
	"path/filepath"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

// feedsBundle is the file name of a feeds bundle: the copy the package ships in Core's share, and a newer one in Core's state.
const feedsBundle = "feeds.bundle"

// openFeeds is the feeds bundle Core uses (issue #5692), or nil.
func openFeeds(share, stateDir string, logf func(string, ...any)) *feedbundle.Bundle {
	return feedbundle.Newest(logf, filepath.Join(share, feedsBundle), filepath.Join(stateDir, feedsBundle))
}

// feedCatalogMethods is GetFeedCatalog, which answers from bundle (nil: unavailable).
func feedCatalogMethods(bundle *feedbundle.Bundle) map[string]method {
	return map[string]method{"GetFeedCatalog": {call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			Locale string `json:"locale"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if bundle == nil {
			return nil, newError(codeUnavailable, "Core has no feeds catalog: its log says why")
		}
		return map[string]any{"version": bundle.Version, "catalog": bundle.Catalog, "texts": bundle.TextsFor(p.Locale)}, nil
	}}}
}
