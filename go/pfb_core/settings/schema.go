// Package settings is Core's native settings (issues #3842, #3924; map #3813): a schema of typed projections, held in
// memory and loaded from a Backend (a file in the state directory, or the Outpost's adapter command).
// docs/misc/core-api-protocol.md documents the API methods over it.
package settings

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Type is a field's native JSON type.
type Type string

const (
	TypeBool   Type = "bool"
	TypeInt    Type = "int"
	TypeEnum   Type = "enum"
	TypeString Type = "string"
	TypeList   Type = "list" // a JSON array of objects, each with the fields Items; Key names the field that identifies one
)

// Field is one setting. A secret is write-only: a read shows only whether it is set. Requires names a bool field of the
// same projection: while that one is false, this bool is held false. A string matches Pattern (when set) and is none of
// Reserved. A list's items are objects of the fields Items, its Key field unique and non-empty across them; Check and
// CheckList (not published) refuse an item whose fields, or a list whose items, do not hold together. Check also refuses a
// scalar field's decoded value, which it gets as {Name: value}. Admit (not published) refuses an item a write adds to a list,
// one whose key the list does not hold yet: a load does not run it, so an item outside its rule still loads and round-trips.
type Field struct {
	Name     string   `json:"name"`
	Type     Type     `json:"type"`
	Default  any      `json:"default"`
	Enum     []string `json:"enum,omitempty"`
	Min      *int64   `json:"min,omitempty"`
	Max      *int64   `json:"max,omitempty"`
	Secret   bool     `json:"secret,omitempty"`
	Requires string   `json:"requires,omitempty"`
	Pattern  string   `json:"pattern,omitempty"`
	Reserved []string `json:"reserved,omitempty"`
	Key      string   `json:"key,omitempty"`
	Items    []Field  `json:"items,omitempty"`

	// Legacy maps a stored token the schema no longer takes to its current value, as PfbConfig's read adapters absorb
	// legacy tokens: a load reads it so, the next save stores the current value, and the API refuses the token.
	Legacy map[string]string `json:"-"`
	// Was is the name that the field of a list item had before: a load reads a stored item's value of that name, and the next save stores
	// it under Name.
	Was string `json:"-"`
	// Retired names fields the items of a list had: a load drops them, as Projection.Retired.
	Retired []string `json:"-"`
	// Upgrade replaces fields that the items of a list had, as Projection.Upgrade.
	Upgrade func(item, stored map[string]json.RawMessage) `json:"-"`
	// Sanitize is what a load makes of a stored string before it validates it (stripWord: as the PHP update pass stripped an
	// alias name in config.xml); the load writes a value it changed back.
	Sanitize func(string) string `json:"-"`
	// Trim takes the white space, line breaks too, off both ends of a pasted string before it is validated. A load keeps it in a list item that is refused without it, as
	// one refused value fails all settings, and so does a check where the settings in force hold the same value.
	Trim bool `json:"-"`
	// OutOfRangeDefault has a load read a stored integer outside Min..Max as Default, for a range the schema narrowed
	// (decisionCacheMax, issue #4607): the next save stores the default, and the API refuses the stored value.
	OutOfRangeDefault bool                                   `json:"-"`
	Check             func(item map[string]any) []FieldError `json:"-"`
	CheckList         func(list []any) []FieldError          `json:"-"` // field names relative to the list: "[i].…"
	Admit             func(item map[string]any) []FieldError `json:"-"`
}

// Projection is a group of fields read and versioned together, published as the resource settings/<ID>. A ReadOnly projection
// is Core's view of the platform: it is read from the backend and never written through the API (a change set that names it
// is refused whole), and Initialize gives it its defaults.
type Projection struct {
	ID       string  `json:"id"`
	ReadOnly bool    `json:"readOnly,omitempty"`
	Fields   []Field `json:"fields"`
	// Retired names fields the schema dropped: a store written before drops them on load instead of refusing to load.
	Retired []string `json:"-"`
	// Upgrade has a load make the fields of today from those of an earlier version, in place, where stored, the values in force, holds the
	// same ones: the next save stores the result, and the API refuses the former fields. It leaves a value that no version wrote, which the load then refuses.
	Upgrade func(values, stored map[string]json.RawMessage) `json:"-"`
	// Check (not published) refuses fields that are valid each on its own and do not hold together.
	Check func(values map[string]any) []FieldError `json:"-"`
}

// Schema is what GetSettingsSchema answers.
type Schema struct {
	Version     int          `json:"schemaVersion"`
	Projections []Projection `json:"projections"`
	// Check (not published) refuses a change, from before to after by projection, whose projections are valid each on its own and do not
	// hold together: its field names start with the projection's. A load does not run it.
	Check func(before, after map[string]map[string]any) []FieldError `json:"-"`
}

// Production is Core's schema. dns: the DNSBL resolver settings pfB-DNS reads, each with
// the default and range today's PHP gives (tests/core/fixtures/settings_dns_parity.json). feeds/<type>: the feeds of
// a type, each once, and the groups that refer to them (tests/core/fixtures/settings_feeds_parity.json).
// ingest: what the feed phase reads of the package settings and the platform (tests/core/fixtures/settings_ingest_parity.json).
// maintenance: what the timed lanes decide from (tests/core/fixtures/settings_maintenance_parity.json).
// policy/ip: the IP policy the Update loop applies (tests/core/fixtures/settings_policy_ip_parity.json).
// feeds/geoip: the nine GeoIP continents (tests/core/fixtures/settings_feeds_geoip_parity.json).
// policy/dnsbl: the DNSBL build policy (tests/core/fixtures/settings_policy_dnsbl_parity.json).
// extras: the Extras credentials and options (tests/core/fixtures/settings_extras_parity.json).
// hooks: the Update hook rows (tests/core/fixtures/settings_hooks_parity.json).
// credentials: the credential sets feeds name (tests/core/fixtures/settings_credentials_parity.json).
// policy/clients: who is who, and which DNS policies apply to whom (tests/core/fixtures/settings_policy_clients_parity.json).
func Production() Schema {
	return Schema{Version: 1, Check: checkChange, Projections: []Projection{dnsProjection(), sharedFeeds("ipv4"), sharedFeeds("ipv6"), sharedFeeds("dnsbl"), scheduleProjection(), ingestProjection(), policyIPProjection(), feedsGeoipProjection(), policyDNSBLProjection(), extrasProjection(), hooksProjection(), maintenanceProjection(), pfbDNSProjection(), crowdSecProjection(), eventsProjection(), spoaProjection(), credentialsProjection(), policyClientsProjection()}}
}

// checkChange is the schema's check of a change: the typed text of Custom Sources, and the Group Policies, against
// the other projections too.
func checkChange(before, after map[string]map[string]any) []FieldError {
	return slices.Concat(checkTypedText(before, after), checkPoliciesDecide(before, after), checkGroupReferences(before, after)) // in schema order
}

func dnsProjection() Projection {
	policy := []string{"ignore", "apex", "honor"}
	return Projection{ID: "dns", Fields: []Field{
		{Name: "replyLogging", Type: TypeBool, Default: true},
		{Name: "tldWildcard", Type: TypeBool, Default: false},
		{Name: "pslIncludePrivate", Type: TypeBool, Default: true},
		{Name: "pslAllowPrivate", Type: TypeBool, Default: false},
		{Name: "pslFeedPrivatePolicy", Type: TypeEnum, Default: "honor", Enum: policy},
		{Name: "pslFeedIcannPolicy", Type: TypeEnum, Default: "honor", Enum: policy},
		{Name: "idnMode", Type: TypeEnum, Default: "off", Enum: idnModes},
		{Name: "idnBlockMalicious", Type: TypeBool, Default: true},
		{Name: "idnEscalateSuspicious", Type: TypeBool, Default: false},
		{Name: "decisionCacheMax", Type: TypeInt, Default: int64(10000), Min: new(int64(1000)), Max: new(int64(5000000)), OutOfRangeDefault: true},
		{Name: "cnameValidation", Type: TypeBool, Default: false},
		{Name: "control", Type: TypeBool, Default: false},
		{Name: "controlLegacy", Type: TypeBool, Default: false, Requires: "control"},
		{Name: "regexCap", Type: TypeBool, Default: false},
		{Name: "metricsClientIp", Type: TypeBool, Default: false},
		{Name: "groupPolicy", Type: TypeBool, Default: false},
		{Name: "groupPolicyBypassList", Type: TypeList, Default: []any{}, Key: "cidr", Check: checkBypassEntry,
			Items: []Field{{Name: "cidr", Type: TypeString, Default: ""}}},
		// The pfB-DNS switch dns/pfb_dns, answered by the Outpost and refused on a write: DNSBL is active only while it is on
		// (pfb_dnsbl_active()). tests/core/fixtures/settings_pfb_dns_parity.json is its parity fixture.
		{Name: "pfbDnsEnabled", Type: TypeBool, Default: false},
	}, Retired: []string{"logViaWebserver", "hstsNullBlocking", "noAaaa", "noAaaaList"}} // #4054, #4056, #6168
}

var idnModes = []string{"off", "confusable", "on"}

// checkBypassEntry holds a Group Policy bypass entry to what pfB-DNS takes and the Outpost lists: an IP address, or one with a prefix
// length of digits (leading zeros included, as pfB-DNS reads them) within its family; no zone, no netmask, lower case as the Outpost stores it.
func checkBypassEntry(item map[string]any) []FieldError {
	entry := item["cidr"].(string)
	address, bits, prefixed := strings.Cut(entry, "/")
	a, err := netip.ParseAddr(address)
	ok := err == nil && a.Zone() == "" && entry == strings.ToLower(entry)
	if ok && prefixed {
		n, err := strconv.Atoi(bits)
		ok = err == nil && strings.Trim(bits, "0123456789") == "" && n <= a.BitLen()
	}
	if !ok {
		return []FieldError{at("cidr", invalidAddressOrCIDR.With())}
	}
	return nil
}

const (
	word      = `^[A-Za-z0-9_]+$`
	printable = `^[^\p{C}<>"]*$` // the Groups editor refuses control characters and < > " in a source
	// script is none or a plain file name: no "/" or control character, not "." or "..", no leading "-" (RE2 has no lookahead:
	// a first character that is none of - . /, or a "." followed by a character that is not ".", or ".." and at least one more)
	script = `^(?:|[^-./\p{C}][^/\p{C}]*|\.[^./\p{C}][^/\p{C}]*|\.\.[^/\p{C}]+)$`
)

// reservedHeaders are the alias names pfBlockerNG builds itself: DNSBL-IP and the GeoIP continents (pfb_header_reserved_error).
var reservedHeaders = []string{"DNSBLIP", "pfB_Top", "pfB_Africa", "pfB_Antarctica", "pfB_Asia", "pfB_Europe", "pfB_NAmerica",
	"pfB_Oceania", "pfB_SAmerica", "pfB_PS"}

// ipActions are the actions of an IP group or a GeoIP continent.
var ipActions = []string{"Disabled", "Deny_Inbound", "Deny_Outbound", "Deny_Both", "Permit_Inbound", "Permit_Outbound",
	"Permit_Both", "Match_Inbound", "Match_Outbound", "Match_Both", "Alias_Deny", "Alias_Permit", "Alias_Match", "Alias_Native"}

var (
	schemeURL   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	userinfoURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*@`)
)

// apiKeyMark stands in a catalog URL where the user types a key.
const apiKeyMark = "_API_KEY_"

// checkFeed refuses a source the Outpost could not store as given: credentials go into a scheme:// URL's userinfo, and a local file is a
// file:// URL.
func checkFeed(item map[string]any) []FieldError {
	url := item["url"].(string)
	if why := checkCredential(item); why != nil {
		return []FieldError{at("credential", why)}
	}
	for _, weak := range []string{"skipCertificateCheck", "allowOldTls"} {
		if item["credential"] != "" && item[weak] == true {
			return []FieldError{at(weak, notWithCredentialSet.With())}
		}
	}
	switch {
	case item["credentials"] != "" && !schemeURL.MatchString(url):
		return []FieldError{at("credentials", credentialsNeedScheme.With())}
	case userinfoURL.MatchString(url):
		return []FieldError{at("url", credentialsInURL.With())}
	case strings.HasPrefix(url, "/"):
		return []FieldError{at("url", localPath.With())}
	}
	if mirrors := item["mirrors"].([]any); len(mirrors) > 0 {
		if item["credentials"] != "" || item["credential"] != "" { // which headers need too
			return []FieldError{at("mirrors", mirrorCredentials.With())}
		}
		for i, raw := range mirrors {
			m := raw.(map[string]any)["url"].(string)
			field := fmt.Sprintf("mirrors[%d].url", i)
			switch {
			case m == url:
				return []FieldError{at(field, duplicateKey.With())}
			case userinfoURL.MatchString(m):
				return []FieldError{at(field, credentialsInURL.With())}
			case strings.HasPrefix(m, "/"):
				return []FieldError{at(field, localPath.With())}
			}
		}
	}
	return nil
}

// admitIPGroup refuses an IP group a write adds under a name whose alias pfB_<name>_v4/_v6 pfBlockerNG builds itself, DNSBL-IP's
// or a GeoIP continent's (#4593), or whose rule starts like those of DoT/DoQ Block or DNS Redirect, which remove it with their own (#5532). A load does not run it, so a group stored under such a name before still loads.
func admitIPGroup(item map[string]any) []FieldError {
	if name := item["name"].(string); name == "DNSBLIP" || slices.Contains(geoipContinents, "pfB_"+name) ||
		strings.HasPrefix(name+"_", "DoT_Block_") || strings.HasPrefix(name+"_", "DNS_Redirect_") {
		return []FieldError{at("name", reservedGroupName.With(name))}
	}
	return nil
}

// checkGroup holds bindAddress to an IP address or none, and bindAddressV6 to an IPv6 address or none.
func checkGroup(item map[string]any) []FieldError {
	if a := item["bindAddress"].(string); a != "" {
		if ip, err := netip.ParseAddr(a); err != nil || ip.Zone() != "" {
			return []FieldError{at("bindAddress", invalidBindAddress.With())}
		}
	}
	if a := item["bindAddressV6"].(string); a != "" {
		if ip, err := netip.ParseAddr(a); err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
			return []FieldError{at("bindAddressV6", invalidBindFamily.With())}
		}
	}
	return nil
}
