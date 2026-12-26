package main

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// feedCheckWait bounds all lookups of a check together, two for most feeds: the page waits 5 s (PFB_CORE_PAGE_TIMEOUT) and
// then blames the service, so a host whose DNS does not answer is refused as "feed host did not resolve" before that
// (issue #5901).
const feedCheckWait = 4 * time.Second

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
			policy := loop.FeedPolicy(ingest, schedule)
			lookups, cancel := context.WithTimeout(ctx, feedCheckWait)
			defer cancel()
			policy.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(lookups, "ip", host)
			}
			reason := policy.Check(ctx, p.URL, p.Rsync)
			return struct {
				Allowed bool   `json:"allowed"`
				Reason  string `json:"reason,omitempty"`
			}{reason == "", reason}, nil
		}},
	}
}
