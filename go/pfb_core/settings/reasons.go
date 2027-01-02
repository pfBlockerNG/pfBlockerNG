package settings

import "github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"

// The reasons a setting is refused. A code is part of the API: a sentence may be reworded under its code, and one that comes to
// say something else needs a new code.
var (
	unknownProjection     = reason.New("unknown_projection", "no such projection")
	unknownField          = reason.New("unknown_field", "no such field")
	readOnlyProjection    = reason.New("read_only_projection", "is read-only: Core reads it from the platform and does not change it")
	notAList              = reason.New("not_a_list", "must be a list")
	notAnObject           = reason.New("not_an_object", "must be an object")
	notABoolean           = reason.New("not_a_boolean", "must be true or false")
	notAnInteger          = reason.New("not_an_integer", "must be a whole number")
	notAString            = reason.New("not_a_string", "must be a string")
	belowMinimum          = reason.New("below_minimum", "must be at least %d", "min")
	aboveMaximum          = reason.New("above_maximum", "must be at most %d", "max")
	notAllowed            = reason.New("not_allowed", "must be one of %v", "allowed")
	patternMismatch       = reason.New("pattern_mismatch", "must match %s", "pattern")
	reservedValue         = reason.New("reserved_value", "%q is reserved", "value")
	unsupportedType       = reason.New("unsupported_type", "field type %q is not supported", "type")
	required              = reason.New("required", "required")
	duplicateKey          = reason.New("duplicate_key", "repeats an earlier item's")
	invalidAddressOrCIDR  = reason.New("invalid_address_or_cidr", "must be an IP address or a CIDR")
	invalidAddress        = reason.New("invalid_address", "must be an IP address without a zone")
	notABoxAddress        = reason.New("not_a_box_address", "must be an address of the box: not unspecified, link-local or IPv4-mapped")
	invalidBindAddress    = reason.New("invalid_bind_address", "must be an IP address or empty")
	invalidBindFamily     = reason.New("invalid_bind_address_family", "must be an IPv6 address or empty")
	invalidProxyURL       = reason.New("invalid_proxy_url", "must use http, https, socks5 or socks5h with a port from 1 to 65535 and no credentials, path or query")
	invalidHTTPURL        = reason.New("invalid_http_url", "must be an http:// or https:// URL with a host, a port from 1 to 65535 if it has one, and no credentials, query, fragment or whitespace")
	hookScriptName        = reason.New("hook_script_name", "must be named for the row's fire point: hook_<when>_")
	hookCredentialSets    = reason.New("hook_credential_sets", "only a Starlark (.star) hook has credential sets")
	notAQuarterHour       = reason.New("not_a_quarter_hour", "must be 0, 15, 30 or 45")
	continentsIncomplete  = reason.New("continents_incomplete", "must hold each of the %d continents once", "count")
	reservedGroupName     = reason.New("reserved_group_name", "%[1]q is reserved: pfBlockerNG uses the name pfB_%[1]s for an alias or a rule of its own", "name")
	urlRequired           = reason.New("url_required", "required unless the feed is disabled")
	localPath             = reason.New("local_path", "a local file is a file:// url")
	apiKeyPlaceholder     = reason.New("api_key_placeholder", "holds the _API_KEY_ placeholder: add the API key or disable the feed")
	credentialsInURL      = reason.New("credentials_in_url", "holds credentials: put them in credentials")
	credentialsNeedScheme = reason.New("credentials_need_scheme", "need a scheme:// url")
	credentialSetMissing  = reason.New("credential_set_missing", "headers and Basic credentials need a credential set")
	credentialSetAndOwn   = reason.New("credential_set_and_own", "a feed has a credential set or credentials of its own, not both")
	credentialSetFormat   = reason.New("credential_set_format", "a feed of this format takes no credential set")
	notWithCredentialSet  = reason.New("not_with_a_credential_set", "a feed with a credential set needs a valid certificate and TLS 1.2 or later")
	mirrorCredentials     = reason.New("mirrors_with_credentials", "a feed with credentials, headers or a credential set has no mirrors")
	bypassAllAlone        = reason.New("bypass_all_alone", "a policy with Bypass All can hold nothing else that decides")
	policyDecidesNothing  = reason.New("policy_decides_nothing", "the policy decides nothing: it needs a DNSBL group, another feature that decides, or Bypass All")
	topListTLDRequired    = reason.New("top_list_tld_required", "TOP1M needs at least one TLD")
	tldAllowTLDRequired   = reason.New("tld_allow_tld_required", "TLD Allow needs at least one TLD")
	dohServerRequired     = reason.New("doh_server_required", "blocking DNS over HTTPS needs at least one server")
	dnsblGroupInUse       = reason.New("dnsbl_group_in_use", "the Group Policy %q uses the DNSBL group %q, which would not exist or be disabled", "policy", "group")
	unknownDNSBLGroup     = reason.New("unknown_dnsbl_group", "there is no DNSBL group %q", "group")
	unknownCredentialSet  = reason.New("unknown_credential_set", "there is no credential set %q", "set")
	credentialLacksFields = reason.New("credential_fields_missing", "the credential set %q has no usable value for %v", "set", "fields")
	unknownFeed           = reason.New("unknown_feed", "there is no feed %q of this type", "feed")
	entryReference        = reason.New("entry_reference", "does not name a %s", "kind")
	notOfAFeedEntry       = reason.New("not_of_a_feed_entry", "only a country and an AS number have one in a group: it belongs to the feed")
	notOfATypedFeed       = reason.New("not_of_a_typed_feed", "a feed whose content is typed has no such setting: it downloads nothing")
	notOfADownload        = reason.New("not_of_a_download", "a feed that is downloaded has no typed content")
	variantOfItself       = reason.New("variant_of_itself", "names the feed itself: only a variant has it")
	lookupFrequency       = reason.New("lookup_frequency", "the text has a domain name, whose addresses change: it needs a frequency from hourly to weekly")
	noAaaaSource          = reason.New("no_aaaa_source", "only a Custom List of domains or TLDs can have the action No AAAA")
	noAaaaLine            = reason.New("no_aaaa_line", "line %d is not one domain, which is all that a Custom List with the action No AAAA takes: %q", "line", "value")
	typedLine             = reason.New("typed_line", "line %d is nothing this type can use: %q", "line", "value")
	typedOtherFamily      = reason.New("typed_other_family", "line %d is an address of the other family: %q", "line", "value")
	typedRegex            = reason.New("typed_regex", "line %d is no regular expression that DNSBL can use: %s", "line", "detail")
	typedRegexTooLong     = reason.New("typed_regex_too_long", `line %[1]d is over the %[2]d-character length cap ("Limit Regex Length to %[2]d Characters")`, "line", "max")
	typedExemptSize       = reason.New("typed_exempt_size", "line %d is outside the size that an Exempt group takes, a prefix length from %d to %d: %q", "line", "min", "max", "value")
	typedASNumber         = reason.New("typed_as_number", "line %d is an AS number, which is an entry of its own in a group: %q", "line", "value")
	noCountryData         = reason.New("no_country_data", "there is no GeoIP data to take the country %q from: download it first", "country")
	unknownCountry        = reason.New("unknown_country", "the GeoIP data has no country %q", "country")
	unknownASN            = reason.New("unknown_asn", "the ASN data has no AS number %q", "asn")
	unknownCategory       = reason.New("unknown_category", "the DNSBL Category provider has no category %q", "category")
	unknownListScript     = reason.New("unknown_list_script", "there is no list script %q for this group type and slot", "script")
)

// platformRefused is a save the platform's adapter refuses in its own words.
var platformRefused = reason.New("platform_refused", "%s", "detail")

// The reasons a load leaves a stored value out: the faults.
var (
	leftOutEmpty = reason.New("left_out_empty",
		"%s: the %s %q is left out: nothing is left of it once the characters that are no letter, digit or underscore are removed",
		"projection", "field", "value")
	leftOutTaken = reason.New("left_out_taken", "%s: the %s %q is left out: it becomes %q, which another one holds",
		"projection", "field", "value", "becomes")
)

// at is the field error of field for r. Every one is made here: TestEveryFieldErrorHasACode refuses a literal anywhere else.
func at(field string, r *reason.Reason) FieldError {
	return FieldError{Field: field, Message: r.Message, Code: r.Code, Params: r.Params}
}

// under is a copy of errs, which may be a check's own list, with prefix before each field; nil when there is none.
func under(prefix string, errs []FieldError) []FieldError {
	var out []FieldError
	for _, e := range errs {
		e.Field = prefix + e.Field
		out = append(out, e)
	}
	return out
}
