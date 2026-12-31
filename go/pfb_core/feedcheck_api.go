package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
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
			refused := policy.Check(ctx, p.URL, p.Rsync)
			return struct {
				Allowed bool   `json:"allowed"`
				Reason  string `json:"reason,omitempty"`
				reason.Why
			}{refused == "", refused, feedRefusal(p.URL, refused)}, nil
		}},
	}
}

// feedRefusals are the reasons of the download's gate for a feed's source, each with its code.
var feedRefusals = []reason.Kind{
	reason.New("feed_source_unsupported", "not a feed source Core can download"),
	reason.New("feed_host_bracketed", "feed host is a bracketed IPv6 literal"),
	reason.New("feed_host_invalid", "feed host is not a valid IDN name"),
	reason.New("feed_host_percent_encoded", "feed host is percent-encoded"),
	reason.New("feed_host_ip_form", "feed host is a non-canonical IP literal"),
	reason.New("feed_host_unresolved", "feed host did not resolve"),
	reason.New("feed_host_internal", "feed host resolves to a non-permitted address"),
	reason.New("feed_rsync_url", "feed rsync URL holds a login, ?, # or an IPv6 address"),
	reason.New("feed_ftp_type", "feed ftp URL has a type suffix"),
	reason.New("feed_ftp_path", "feed ftp path contains a control character"),
	reason.New("feed_ftp_login", "feed ftp credentials contain a control character"),
	reason.New("feed_ftp_no_file", "feed ftp URL names no file"),
}

// localFeedUnreadable is why the platform does not serve a local feed, in its own words.
var localFeedUnreadable = reason.New("local_feed_unreadable", "%s", "detail")

// feedRefusal is the code for refused, the gate's English for the source url; nothing for an accepted source.
func feedRefusal(url, refused string) reason.Why {
	for _, kind := range feedRefusals {
		if why := kind.With(); why.Message == refused {
			return why.Why()
		}
	}
	if refused != "" && strings.HasPrefix(strings.TrimSpace(url), "file://") {
		return localFeedUnreadable.With(refused).Why()
	}
	return reason.Why{}
}
