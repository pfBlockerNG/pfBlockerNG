// Package settings is Core's native settings (issues #3842, #3924; map #3813): a schema of typed projections, held in
// memory and loaded from a Backend (a file in the state directory, or the Outpost's adapter command).
// docs/misc/core-api-protocol.md documents the API methods over it.
package settings

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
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
	// Sanitize is what a load makes of a stored string before it validates it (stripWord: as the PHP update pass stripped an
	// alias name and a feed header in config.xml); the load writes a value it changed back.
	Sanitize func(string) string `json:"-"`
	// Upgrade is Legacy for an item of a list whose fields together hold what the schema no longer takes: a load gives it each item beside
	// the stored one of that key, to change in place.
	Upgrade func(item, stored map[string]json.RawMessage) `json:"-"`
	// OutOfRangeDefault has a load read a stored integer outside Min..Max as Default, for a range the schema narrowed
	// (decisionCacheMax, issue #4607): the next save stores the default, and the API refuses the stored value.
	OutOfRangeDefault bool                                   `json:"-"`
	Check             func(item map[string]any) []FieldError `json:"-"`
	CheckList         func(list []any) []FieldError          `json:"-"` // field names relative to the list: "[i].…"
	Admit             func(item map[string]any) []FieldError `json:"-"`
	// Added refuses an item a change adds to a list, as Admit does, and in a dry run too: no page's dry run sends such a list. It gets the
	// list's current items, for an item that says what one of them says under another key.
	Added func(item map[string]any, current []any) []FieldError `json:"-"`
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
// the default and range today's PHP gives (tests/core/fixtures/settings_dns_parity.json). feeds/<type>: the IP and
// DNSBL groups and their feeds, as far as downloading and parsing them needs (tests/core/fixtures/settings_feeds_parity.json).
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
	return Schema{Version: 1, Check: checkChange, Projections: []Projection{dnsProjection(), feeds("ipv4"), feeds("ipv6"), feeds("dnsbl"), scheduleProjection(), ingestProjection(), policyIPProjection(), feedsGeoipProjection(), policyDNSBLProjection(), extrasProjection(), hooksProjection(), maintenanceProjection(), pfbDNSProjection(), crowdSecProjection(), eventsProjection(), spoaProjection(), credentialsProjection(), policyClientsProjection()}}
}

// checkChange is the schema's check of a change: the feed headers, the Regex Lists, and the Group Policies against the other projections.
func checkChange(before, after map[string]map[string]any) []FieldError {
	return slices.Concat(checkCustomHeaders(before, after), checkRegexes(before, after), checkGroupReferences(before, after)) // in schema order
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
		{Name: "noAaaa", Type: TypeBool, Default: false},
		noAaaaList(),
		{Name: "groupPolicy", Type: TypeBool, Default: false},
		{Name: "groupPolicyBypassList", Type: TypeList, Default: []any{}, Key: "cidr", Check: checkBypassEntry,
			Items: []Field{{Name: "cidr", Type: TypeString, Default: ""}}},
		// The pfB-DNS switch dns/pfb_dns, answered by the Outpost and refused on a write: DNSBL is active only while it is on
		// (pfb_dnsbl_active()). tests/core/fixtures/settings_pfb_dns_parity.json is its parity fixture.
		{Name: "pfbDnsEnabled", Type: TypeBool, Default: false},
	}, Retired: []string{"logViaWebserver", "hstsNullBlocking"}} // #4054, #4056
}

var idnModes = []string{"off", "confusable", "on"}

// noAaaaList is the noAAAA list. An entry is a domain as pfB-DNS keys it, a leading dot for its wildcard flag: printable ASCII but for
// , % # and upper case (the stored row is split at the comma, and the Outpost cuts a line at # and lowers it; no domain the DNSBL page
// saves has a %), no second leading dot.
func noAaaaList() Field {
	return Field{Name: "noAaaaList", Type: TypeList, Default: []any{}, Key: "domain", CheckList: checkNoAaaaDomains, Admit: admitNoAaaaDomain, Items: []Field{
		{Name: "domain", Type: TypeString, Default: "", Pattern: `^\.?[\x21\x22\x24\x26-\x2b\x2d\x2f-\x40\x5b-\x7e][\x21\x22\x24\x26-\x2b\x2d-\x40\x5b-\x7e]*$`}}}
}

// checkNoAaaaDomains refuses each item of a noAAAA list that names the domain of an earlier one, plain and as a wildcard: pfB-DNS
// keeps one flag per domain.
func checkNoAaaaDomains(list []any) []FieldError {
	var errs []FieldError
	seen := map[string]bool{}
	for i, item := range list {
		d := strings.TrimPrefix(item.(map[string]any)["domain"].(string), ".")
		if seen[d] {
			errs = append(errs, at(fmt.Sprintf("[%d].domain", i), duplicateDomain.With()))
		}
		seen[d] = true
	}
	return errs
}

// admitNoAaaaDomain holds a noAAAA entry a write adds to what the DNSBL page saves (pfb_filter's domain rule once its trailing dots
// are off, as the whitelist's checkWhitelistDomain), so that a later page save does not refuse the stored line.
func admitNoAaaaDomain(item map[string]any) []FieldError {
	d := strings.TrimRight(item["domain"].(string), ".")
	if !pattern(`^[a-z0-9_.-]{1,254}$`).MatchString(d) || checkWhitelistDomain(map[string]any{"domain": d}) != nil {
		return []FieldError{at("domain", invalidNoAaaaDomain.With())}
	}
	return nil
}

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

// feeds is the projection feeds/<kind>: the groups of one Groups editor tab (IPv4, IPv6, DNSBL) with their feeds. The
// Outpost translates what is local to it: the source interface is the IPv4 and the IPv6 address to bind, a local file a
// file:// URL, and a URL's userinfo the write-only credentials.
func feeds(kind string) Projection {
	ip := kind != "dnsbl"
	name, actions, formats, kinds := word, []string{"Disabled", "unbound"}, []string{"auto", "rsync"}, []string{"feed"}
	if ip {
		name = `^[A-Za-z0-9_]{1,24}$` // pfB_<name>_v4 within PF's 31 characters
		actions = ipActions
		formats = []string{"auto", "regex", "whois", "asn", "rsync"}
		kinds = append(kinds, "country")
	}
	feed := []Field{
		{Name: "header", Type: TypeString, Default: "", Pattern: word, Reserved: reservedHeaders, Sanitize: stripWord},
		{Name: "kind", Type: TypeEnum, Default: "feed", Enum: kinds},
		{Name: "state", Type: TypeEnum, Default: "enabled", Enum: []string{"enabled", "disabled", "hold", "flex"}},
		{Name: "format", Type: TypeEnum, Default: "auto", Enum: formats},
		{Name: "url", Type: TypeString, Default: "", Pattern: printable},
		{Name: "credentials", Type: TypeString, Default: "", Pattern: `^[^\p{C}<>"/?#]*$`, Secret: true}, // / ? # end a userinfo
		{Name: "preScript", Type: TypeString, Default: "", Pattern: script},
		{Name: "postScript", Type: TypeString, Default: "", Pattern: script},
	}
	feed = append(feed, credentialFields()...)
	feed = append(feed, catalogFields()...)
	if ip {
		feed = append(feed, Field{Name: "code", Type: TypeString, Default: "", Pattern: `^[A-Za-z0-9_]*$`})
	} else {
		feed = append(feed, Field{Name: "action", Type: TypeEnum, Default: "deny", Enum: []string{"deny", "permit"}})
	}
	group := []Field{
		{Name: "name", Type: TypeString, Default: "", Pattern: name, Sanitize: stripWord},
		{Name: "action", Type: TypeEnum, Default: "Disabled", Enum: actions},
		{Name: "updateFrequency", Type: TypeEnum, Default: "Never",
			Enum: []string{"Never", "01hour", "02hours", "03hours", "04hours", "06hours", "08hours", "12hours", "EveryDay", "Weekly"}},
		{Name: "bindAddress", Type: TypeString, Default: ""},
		{Name: "bindAddressV6", Type: TypeString, Default: ""},
		{Name: "customList", Type: TypeString, Default: ""},
	}
	if kind == "ipv4" {
		group = append(group, Field{Name: "suppressionCidr", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(32))}) // 0: Disabled
	}
	if ip {
		group = append(group, Field{Name: "whoisConvert", Type: TypeBool, Default: false}, listClass(), statesRemoval())
	}
	group = append(group, Field{Name: "entries", Type: TypeList, Default: []any{}, Key: "header", Items: feed, Check: func(item map[string]any) []FieldError { return checkEntry(feed, item) }})
	groups := Field{Name: "groups", Type: TypeList, Default: []any{}, Key: "name", Items: group, Check: checkGroup, CheckList: uniqueHeaders}
	if ip {
		groups.Admit = admitIPGroup
	}
	return Projection{ID: "feeds/" + kind, Fields: []Field{groups}}
}

var (
	schemeURL   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	userinfoURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*@`)
)

// apiKeyMark stands in a catalog URL where the user types a key.
const apiKeyMark = "_API_KEY_"

// countryFields are what an entry of the kind country has (#6124); any other field of an entry is a feed's.
var countryFields = []string{"header", "kind", "code", "state", "preScript", "postScript"}

// checkEntry checks an entry of a group, which has fields, by its kind.
func checkEntry(fields []Field, item map[string]any) []FieldError {
	if item["kind"] != "country" {
		if code, ok := item["code"]; ok && code != "" {
			return []FieldError{at("code", notOfAFeed.With())}
		}
		return checkFeed(item)
	}
	for _, f := range fields {
		if !slices.Contains(countryFields, f.Name) && !reflect.DeepEqual(item[f.Name], f.Default) {
			return []FieldError{at(f.Name, notOfACountry.With())}
		}
	}
	switch {
	case item["state"] != "enabled" && item["state"] != "disabled":
		return []FieldError{at("state", countryState.With())}
	case item["state"] == "enabled" && item["code"] == "":
		return []FieldError{at("code", countryRequired.With())}
	}
	return nil
}

// checkFeed refuses a source the Outpost could not store as given (credentials go into a scheme:// URL's userinfo, a
// local file is a file:// URL), then applies the Groups editor's rule for a feed that is not disabled: it needs a
// source, and not the placeholder of an API key the user has not filled in.
func checkFeed(item map[string]any) []FieldError {
	url := item["url"].(string)
	if why := checkCredential(item); why != nil {
		return []FieldError{at("credential", why)}
	}
	switch {
	case item["credentials"] != "" && !schemeURL.MatchString(url):
		return []FieldError{at("credentials", credentialsNeedScheme.With())}
	case userinfoURL.MatchString(url):
		return []FieldError{at("url", credentialsInURL.With())}
	case strings.HasPrefix(url, "/"):
		return []FieldError{at("url", localPath.With())}
	case item["state"] == "disabled":
	case url == "":
		return []FieldError{at("url", urlRequired.With())}
	case strings.Contains(url, apiKeyMark):
		return []FieldError{at("url", apiKeyPlaceholder.With())}
	}
	return nil
}

// uniqueHeaders holds a feed header to one group of the type: it names one file in the type's directory.
func uniqueHeaders(groups []any) []FieldError {
	seen := map[any]bool{}
	var errs []FieldError
	for i, g := range groups {
		for j, f := range g.(map[string]any)["entries"].([]any) {
			header := f.(map[string]any)["header"]
			if seen[header] {
				errs = append(errs, at(fmt.Sprintf("[%d].entries[%d].header", i, j), duplicateHeader.With()))
			}
			seen[header] = true
		}
	}
	return errs
}

// checkCustomHeaders refuses a change after which a feed has the header of a group's own entries, "<group>_custom", beside them: both would
// be one file of the type. A pair that was there before, the feed in the same group and the entries the same group's, is no reason to refuse.
func checkCustomHeaders(before, after map[string]map[string]any) []FieldError {
	type pair struct{ feedGroup, header, owner string }
	var errs []FieldError
	for _, kind := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl"} {
		had, owners := map[pair]bool{}, customHeaders(before[kind])
		for _, g := range items(before[kind], "groups") {
			for _, header := range texts(g, "entries", "header") {
				had[pair{g["name"].(string), header, owners[header]}] = true
			}
		}
		owners = customHeaders(after[kind])
		for i, g := range items(after[kind], "groups") {
			for j, header := range texts(g, "entries", "header") {
				if owner := owners[header]; owner != "" && !had[pair{g["name"].(string), header, owner}] {
					errs = append(errs, at(fmt.Sprintf("%s.groups[%d].entries[%d].header", kind, i, j), customListHeader.With(owner)))
				}
			}
		}
	}
	return errs
}

// customHeaders are the headers of the groups' own entries, "<group>_custom", each with its group's name.
func customHeaders(feeds map[string]any) map[string]string {
	headers := map[string]string{}
	for _, g := range items(feeds, "groups") {
		if name := g["name"].(string); g["customList"] != "" {
			headers[name+"_custom"] = name
		}
	}
	return headers
}

// admitIPGroup refuses an IP group a write adds under a name whose alias pfB_<name>_v4/_v6 pfBlockerNG builds itself, DNSBL-IP's
// or a GeoIP continent's (#4593). A load does not run it, so a group stored under such a name before still loads.
func admitIPGroup(item map[string]any) []FieldError {
	if name := item["name"].(string); name == "DNSBLIP" || slices.Contains(geoipContinents, "pfB_"+name) {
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
