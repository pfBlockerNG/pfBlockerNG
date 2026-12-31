package main

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// catalogNotWaiting: another catalog waits by now, or none does.
var catalogNotWaiting = reason.New("catalog_not_waiting", "the feeds catalog %s does not wait to be accepted", "version")

// feedCatalogMethods is GetFeedCatalog and AcceptFeedCatalog, over InUse and Accept of the feeds bundle Core keeps (#5692).
func feedCatalogMethods(inUse func() (*feedbundle.Bundle, string), accept func(version string) error) map[string]method {
	return map[string]method{
		"GetFeedCatalog": {call: func(_ context.Context, params []byte) (any, error) {
			var p struct {
				Locale string `json:"locale"`
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			bundle, waiting := inUse()
			if bundle == nil {
				return nil, newError(codeUnavailable, "Core has no feeds catalog: its log says why")
			}
			answer := map[string]any{"version": bundle.Version, "catalog": bundle.Catalog, "texts": bundle.TextsFor(p.Locale)}
			if bundle.Categories != nil {
				answer["categories"] = bundle.Categories
			}
			if waiting != "" {
				answer["waiting"] = waiting
			}
			return answer, nil
		}},
		"AcceptFeedCatalog": {mutating: true, call: func(_ context.Context, params []byte) (any, error) {
			var p struct {
				RequestID string `json:"requestId"`
				Version   string `json:"version"`
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			if err := accept(p.Version); errors.Is(err, feedbundle.ErrNotWaiting) {
				return nil, newError(codeConflict, catalogNotWaiting.With(p.Version).Message).because(catalogNotWaiting, p.Version)
			} else if err != nil {
				return nil, newError(codeUnavailable, err.Error())
			}
			return map[string]string{"version": p.Version}, nil
		}},
	}
}

// feedUpdates is the setting that Kept follows; "" when it cannot be read, so that Core neither downloads nor drops anything.
func feedUpdates(lanes *laneSettings) string {
	s, _ := lanes.read()
	return s.FeedCatalogUpdates
}

// startFeeds puts the installed bundle in use and follows the settings of store until stop, which waits for the end of it.
func startFeeds(ctx context.Context, kept *feedbundle.Kept, lanes *laneSettings, store *settings.Store) (stop func()) {
	kept.Start(feedUpdates(lanes))
	changed := make(chan struct{}, 1)
	store.Watch(func() {
		select {
		case changed <- struct{}{}:
		default: // it reads the settings after this anyway
		}
	})
	ctx, end := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() { followFeeds(ctx, kept, lanes, changed, time.Minute, time.Hour); close(ended) }()
	return func() { end(); <-ended }
}

// followFeeds has kept follow the settings, at once when changed says so, and check for a new bundle first after it starts and
// then every so often, as long as the package is on and scheduled work is not disabled. It returns when ctx ends.
func followFeeds(ctx context.Context, kept *feedbundle.Kept, lanes *laneSettings, changed <-chan struct{}, first, every time.Duration) {
	check := time.NewTimer(first)
	defer check.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			contain.Do(lanes.logf, "the feed catalog", func() { kept.Follow(feedUpdates(lanes)) })
		case <-check.C:
			contain.Do(lanes.logf, "the feed catalog", func() {
				s, _ := lanes.read()
				kept.Follow(s.FeedCatalogUpdates)
				if s.Enabled && !s.ScheduledWorkDisabled {
					kept.Check(ctx)
					kept.Follow(feedUpdates(lanes)) // a download takes up to a minute, and the setting may be another by now
				}
			})
			check.Reset(every)
		}
	}
}

// feedProxy is the platform's proxy for the feeds repository, as an Update uses it for a feed.
func feedProxy(store *settings.Store) func() (*url.URL, error) {
	return func() (*url.URL, error) {
		ingest, err := store.GetClear("ingest")
		if err != nil {
			return nil, err
		}
		if ingest["proxyUnusable"] == true {
			return nil, errors.New("the configured proxy cannot be used")
		}
		return update.Proxy(ingest)
	}
}
