package main

import (
	"context"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// feedCheckMethods serves CheckFeedURL (issue #4510): whether a feed's download would accept its URL, by the download's own
// gate over the settings' feed-host policy, so the feed edit page resolves no feed host itself.
func feedCheckMethods(st *settings.Store, loop *update.Loop) map[string]method {
	return map[string]method{
		"CheckFeedURL": {call: func(ctx context.Context, params []byte) (any, error) {
			var p struct {
				URL   string `json:"url"`
				Rsync bool   `json:"rsync"`
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			if p.URL == "" {
				return nil, newError(codeInvalidArgument, "no feed URL to check", fieldError{Field: "url", Message: "is required"})
			}
			ingest, err := st.GetClear("ingest")
			if err != nil {
				return nil, settingsError(err, "")
			}
			schedule, err := st.GetClear("schedule")
			if err != nil {
				return nil, settingsError(err, "")
			}
			reason := loop.FeedPolicy(ingest, schedule).Check(ctx, p.URL, p.Rsync)
			return struct {
				Allowed bool   `json:"allowed"`
				Reason  string `json:"reason,omitempty"`
			}{reason == "", reason}, nil
		}},
	}
}
