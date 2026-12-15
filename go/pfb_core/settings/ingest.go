package settings

import (
	"net/netip"
	"net/url"
	"strconv"
)

// ingestProjection is settings/ingest (issue #3975): what the feed phase reads of the package settings and of the platform it
// runs on, as the Outpost reads them from its configuration and the box. It is read-only: Core never changes any of it, so a
// change set that names it is refused. Where a value is a list of addresses, the Outpost lists each once and only the ones the
// lists below hold (no zone, nothing the box could not own); Core still refuses the rest, as it does not trust a backend.
// tests/core/fixtures/settings_ingest_parity.json is the parity fixture.
func ingestProjection() Projection {
	return Projection{ID: "ingest", ReadOnly: true, Fields: []Field{
		{Name: "suppression", Type: TypeBool, Default: true},
		{Name: "suppressionCidrV4", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(17))}, // 0: Disabled
		{Name: "suppressionCidrV6", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(64))}, // 0: Disabled
		{Name: "dnsblIp", Type: TypeBool, Default: false},
		{Name: "dnsblParseMode", Type: TypeEnum, Default: "ports", Enum: []string{"strict", "ports", "lenient"}}, // issue #4272
		{Name: "feedHostFilter", Type: TypeBool, Default: true},
		{Name: "feedHostAllowlist", Type: TypeList, Default: []any{}, Key: "cidr", Check: checkAllowEntry,
			Items: []Field{{Name: "cidr", Type: TypeString, Default: ""}}},
		{Name: "selfAddresses", Type: TypeList, Default: []any{}, Key: "address", Check: checkSelfAddress,
			Items: []Field{{Name: "address", Type: TypeString, Default: ""}}},
		{Name: "proxyUrl", Type: TypeString, Default: "", Check: checkProxyURL},
		{Name: "proxyUser", Type: TypeString, Default: ""},
		{Name: "proxyPassword", Type: TypeString, Default: "", Secret: true},
		{Name: "proxyUnusable", Type: TypeBool, Default: false},
		{Name: "scheduledWorkDisabled", Type: TypeBool, Default: false},
		// pfBlockerNG's master switch gen/enable_cb is off (issue #4563): Core runs no Update but the apply that takes the
		// package down.
		{Name: "packageDisabled", Type: TypeBool, Default: false},
		// The apply window gen/pfb_quiet_hours (schedule.InApplyWindow): "" for none, else zero-padded HH:MM-HH:MM. The Outpost
		// answers "" for every value today's reader takes as no window (tests/core/fixtures/settings_apply_window_parity.json);
		// a start equal to the end passes the pattern and is no window too, though the Outpost never sends one.
		{Name: "applyWindow", Type: TypeString, Default: "", Pattern: `^(?:(?:[01][0-9]|2[0-3]):[0-5][0-9]-(?:[01][0-9]|2[0-3]):[0-5][0-9])?$`},
		// The retry cap gen/skipfeed (0: none): a feed's failed downloads today at or past it stop its retries (issue #4038).
		{Name: "skipFeedLimit", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(6))},
		// The ADR-49 feed sanity scan gen/pfb_feed_sanity.
		{Name: "feedSanity", Type: TypeBool, Default: false},
	}, Retired: []string{"sinkholeV4", "sinkholeV6", "dnsblLenient"}} // #4054; dnsblLenient: #4273
}

// checkAllowEntry holds an allowlist entry to an IP address or a CIDR: the forms the feed policy parses, with no zone.
func checkAllowEntry(item map[string]any) []FieldError {
	entry := item["cidr"].(string)
	if _, err := netip.ParsePrefix(entry); err == nil {
		return nil
	}
	if a, err := netip.ParseAddr(entry); err == nil && a.Zone() == "" {
		return nil
	}
	return []FieldError{{Field: "cidr", Message: "must be an IP address or a CIDR"}}
}

// checkSelfAddress holds a listed address of the box to an IP address that is none of: with a zone, unspecified, link-local, or
// an IPv4-mapped IPv6 one (which would exempt the IPv4 address under another spelling).
func checkSelfAddress(item map[string]any) []FieldError {
	a, err := netip.ParseAddr(item["address"].(string))
	switch {
	case err != nil || a.Zone() != "":
		return []FieldError{{Field: "address", Message: "must be an IP address without a zone"}}
	case a.IsUnspecified() || a.IsLinkLocalUnicast() || a.Is4In6():
		return []FieldError{{Field: "address", Message: "must be an address of the box: not unspecified, link-local or IPv4-mapped"}}
	}
	return nil
}

// checkProxyURL holds a proxy to none or to a supported scheme://host:port URL, with credentials in their own fields.
func checkProxyURL(v map[string]any) []FieldError {
	proxy := v["proxyUrl"].(string)
	if proxy == "" {
		return nil
	}
	u, err := url.Parse(proxy)
	if err == nil && (u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "socks5" || u.Scheme == "socks5h") &&
		u.Hostname() != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" {
		if port, err := strconv.Atoi(u.Port()); err == nil && port >= 1 && port <= 65535 {
			return nil
		}
	}
	return []FieldError{{Field: "proxyUrl", Message: "must use http, https, socks5 or socks5h with a port from 1 to 65535 and no credentials, path or query"}}
}
