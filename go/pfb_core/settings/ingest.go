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
		// The filter for private and reserved addresses; off, the CIDR limits count for nothing either.
		{Name: "reservedFilter", Type: TypeBool, Default: true},
		{Name: "cidrLimitV4", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(17))}, // 0: Disabled
		{Name: "cidrLimitV6", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(64))}, // 0: Disabled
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
		// The retry cap gen/skipfeed (0: none): a feed's failed downloads today at or past it stop its retries (issue #4038).
		{Name: "skipFeedLimit", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(6))},
		// The ADR-49 feed sanity scan gen/pfb_feed_sanity.
		{Name: "feedSanity", Type: TypeBool, Default: false},
		// gen/pfb_require_converter_scripts: a feed that is no plain text needs a pre-script (issue #5136).
		{Name: "requireConverterScripts", Type: TypeBool, Default: true},
	}, Retired: []string{"sinkholeV4", "sinkholeV6", "dnsblLenient", "applyWindow", "suppression", "suppressionCidrV4", "suppressionCidrV6"}} // #4054; dnsblLenient: #4273; applyWindow: #5991; suppression*: #6162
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
	return []FieldError{at("cidr", invalidAddressOrCIDR.With())}
}

// checkSelfAddress holds a listed address of the box to an IP address that is none of: with a zone, unspecified, link-local, or
// an IPv4-mapped IPv6 one (which would exempt the IPv4 address under another spelling).
func checkSelfAddress(item map[string]any) []FieldError {
	a, err := netip.ParseAddr(item["address"].(string))
	switch {
	case err != nil || a.Zone() != "":
		return []FieldError{at("address", invalidAddress.With())}
	case a.IsUnspecified() || a.IsLinkLocalUnicast() || a.Is4In6():
		return []FieldError{at("address", notABoxAddress.With())}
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
	return []FieldError{at("proxyUrl", invalidProxyURL.With())}
}
