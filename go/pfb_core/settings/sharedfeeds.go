package settings

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"go4.org/netipx"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

const uuid = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

// entryRefs are the forms of what an entry of each kind refers to. No text has the form of two kinds, so ref alone identifies an entry.
var entryRefs = map[string]*regexp.Regexp{
	"feed":     regexp.MustCompile(`^` + uuid + `$`),                  // the id of a feed of the type
	"country":  regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`),         // a code of the GeoIP data, such as NL or NL_rep
	"asn":      regexp.MustCompile(`^AS[1-9][0-9]{0,9}$`),             // an AS number
	"category": regexp.MustCompile(`^[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$`), // <provider id>/<category> of DNSBL Category (issue #6102)
}

// sharedFeeds is the projection feeds/<kind>: the feeds of the type, each once, and its groups, whose entries name feeds and data
// that Core has already (issue #6119). A feed is downloaded, or typed: a Custom Source (issue #6130). The Outpost translates what is local
// to it: the source interface is the IPv4 and the IPv6 address to bind, a local file a file:// URL, and a URL's userinfo the write-only
// credentials.
func sharedFeeds(kind string) Projection {
	ip := kind != "dnsbl"
	name, actions, formats, kinds := word, []string{"Disabled", "unbound"}, []string{"auto", "rsync"}, []string{"feed", "category"}
	if ip {
		name = `^[A-Za-z0-9_]{1,24}$` // pfB_<name>_v4 within PF's 31 characters
		actions, formats, kinds = append(slices.Clone(ipActions), "Exempt"), []string{"auto", "regex", "rsync"}, []string{"feed", "country", "asn"}
	}
	feed := []Field{
		{Name: "id", Type: TypeString, Default: "", Pattern: `^` + uuid + `$`},               // the catalog's for a feed of the catalog, else a random one
		{Name: "catalogFeed", Type: TypeString, Default: "", Pattern: `^(?:` + uuid + `)?$`}, // the catalog feed a variant was made from
		{Name: "name", Type: TypeString, Default: "", Pattern: `^[A-Za-z0-9_]*$`, Reserved: reservedHeaders},
		{Name: "state", Type: TypeEnum, Default: "enabled", Enum: []string{"enabled", "hold"}},
		{Name: "skipCertificateCheck", Type: TypeBool, Default: false},
		{Name: "allowOldTls", Type: TypeBool, Default: false},
		{Name: "typed", Type: TypeBool, Default: false},
		{Name: "text", Type: TypeString, Default: ""},
		{Name: "format", Type: TypeEnum, Default: "auto", Enum: formats},
		{Name: "url", Type: TypeString, Default: "", Pattern: printable, Trim: true}, // the download trims it too
		{Name: "mirrors", Type: TypeList, Default: []any{}, Key: "url", Items: []Field{{Name: "url", Type: TypeString, Default: "", Pattern: printable, Trim: true}}},
		{Name: "credentials", Type: TypeString, Default: "", Pattern: `^[^\p{C}<>"/?#]*$`, Secret: true, Trim: true}, // / ? # end a userinfo
		{Name: "preScript", Type: TypeString, Default: "", Pattern: script},
		{Name: "postScript", Type: TypeString, Default: "", Pattern: script},
		{Name: "updateFrequency", Type: TypeEnum, Default: "Never", Enum: updateFrequencies},
		{Name: "ownTime", Type: TypeBool, Default: false}, // off: the Default Schedule
		{Name: "bindAddress", Type: TypeString, Default: ""},
		{Name: "bindAddressV6", Type: TypeString, Default: ""},
	}
	feed = slices.Concat(feed, slotFields(), credentialFields())
	entry := []Field{
		{Name: "kind", Type: TypeEnum, Default: "feed", Enum: kinds},
		{Name: "ref", Type: TypeString, Default: ""},
		{Name: "enabled", Type: TypeBool, Default: true},
	}
	group := []Field{
		{Name: "name", Type: TypeString, Default: "", Pattern: name, Sanitize: stripWord},
		{Name: "action", Type: TypeEnum, Default: "Disabled", Enum: actions},
	}
	if ip {
		entry = append(entry, // a country's and an AS number's; a feed has its own
			Field{Name: "name", Type: TypeString, Default: "", Pattern: `^[A-Za-z0-9_]*$`, Reserved: reservedHeaders},
			Field{Name: "preScript", Type: TypeString, Default: "", Pattern: script},
			Field{Name: "postScript", Type: TypeString, Default: "", Pattern: script})
		group = append(group, listClass(), statesRemoval())
	} else {
		feed = append(feed, Field{Name: "content", Type: TypeEnum, Default: "domains", Enum: []string{"domains", "regex", "tlds"}}) // of a typed feed (issue #6162)
		entry = append(entry, Field{Name: "action", Type: TypeEnum, Default: "deny", Enum: []string{"deny", "permit", dnsbl.NoAAAA}})
	}
	if kind == "ipv4" {
		group = append(group, Field{Name: "cidrLimit", Was: "suppressionCidr", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(32))}) // 0: Disabled
	}
	group = append(group, Field{Name: "entries", Type: TypeList, Default: []any{}, Key: "ref", Items: entry, Check: checkEntry})
	groups := Field{Name: "groups", Type: TypeList, Default: []any{}, Key: "name", Items: group}
	if ip {
		groups.Admit = admitIPGroup
	}
	return Projection{ID: "feeds/" + kind, Check: checkSharedFeeds, Fields: []Field{
		{Name: "feeds", Type: TypeList, Default: []any{}, Key: "id", Items: feed, Upgrade: splitFlex, Check: func(item map[string]any) []FieldError { return checkSharedFeed(kind, feed, item) }},
		groups,
	}}
}

// splitFlex makes the state "flex" of before #6582 an enabled feed with the two settings that it stood for. It did nothing for a feed with a credential set.
func splitFlex(feed, stored map[string]json.RawMessage) {
	if !holds(feed["state"], "flex") || !holds(stored["state"], "flex") {
		return
	}
	feed["state"] = json.RawMessage(`"enabled"`)
	if set := feed["credential"]; len(set) > 0 && !holds(set, "") {
		return
	}
	for _, name := range []string{"skipCertificateCheck", "allowOldTls"} {
		if _, ok := feed[name]; !ok {
			feed[name] = json.RawMessage("true")
		}
	}
}

// typedFields are what a typed feed has; any other field is a download's.
var typedFields = []string{"id", "name", "typed", "text", "content", "preScript", "postScript", "updateFrequency", "ownTime", "weekday", "hour", "minute"}

// checkSharedFeed checks one feed of the type kind, which has fields.
func checkSharedFeed(kind string, fields []Field, item map[string]any) []FieldError {
	if item["name"] == "" {
		return []FieldError{at("name", required.With())}
	}
	if item["typed"] == true {
		for _, f := range fields {
			if !slices.Contains(typedFields, f.Name) && !reflect.DeepEqual(item[f.Name], f.Default) {
				return []FieldError{at(f.Name, notOfATypedFeed.With())}
			}
		}
		if item["updateFrequency"] == "Never" && customsource.HasNames(item["text"].(string), kind) {
			return []FieldError{at("updateFrequency", lookupFrequency.With())}
		}
		return nil
	}
	switch {
	case item["text"] != "":
		return []FieldError{at("text", notOfADownload.With())}
	case contentOf(kind, item) != kind:
		return []FieldError{at("content", notOfADownload.With())}
	case item["catalogFeed"] == item["id"]:
		return []FieldError{at("catalogFeed", variantOfItself.With())}
	}
	if errs := checkGroup(item); errs != nil { // the addresses to bind
		return errs
	}
	return checkFeed(item)
}

// contentOf is what the text of a typed feed of the type kind is a list of, as customsource.Read takes it: the type itself, or the other content
// that a DNSBL feed can have.
func contentOf(kind string, feed map[string]any) string {
	if content, _ := feed["content"].(string); content != "" && content != "domains" {
		return content
	}
	return kind
}

// checkEntry checks one entry of a group by its kind. Only a country and an AS number have a name and scripts of their own.
func checkEntry(item map[string]any) []FieldError {
	kind := item["kind"].(string)
	if !entryRefs[kind].MatchString(item["ref"].(string)) {
		return []FieldError{at("ref", entryReference.With(kind))}
	}
	if kind == "country" || kind == "asn" {
		if item["name"] == "" {
			return []FieldError{at("name", required.With())}
		}
		return nil
	}
	for _, field := range []string{"name", "preScript", "postScript"} {
		if v, ok := item[field]; ok && v != "" {
			return []FieldError{at(field, notOfAFeedEntry.With())}
		}
	}
	return nil
}

// checkSharedFeeds refuses two feeds of one name, an entry whose feed is not there, two entries of a group that have one name in the logs, and
// a downloaded feed that a group has on without an address, or with the placeholder of an API key the user has not filled in.
func checkSharedFeeds(values map[string]any) []FieldError {
	var errs []FieldError
	names, taken, on, named := map[string]string{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, f := range items(values, "feeds") {
		named[f["id"].(string)] = f["typed"] == true && f["content"] != "regex"
		name := f["name"].(string)
		if taken[name] {
			errs = append(errs, at(fmt.Sprintf("feeds[%d].name", i), duplicateKey.With()))
		}
		names[f["id"].(string)], taken[name] = name, true
	}
	for i, g := range items(values, "groups") {
		used := map[string]bool{}
		for j, e := range items(g, "entries") {
			place, ref := fmt.Sprintf("groups[%d].entries[%d].", i, j), e["ref"].(string)
			name, _ := e["name"].(string)
			if e["kind"] == "feed" {
				var ok bool
				if name, ok = names[ref]; !ok {
					errs = append(errs, at(place+"ref", unknownFeed.With(ref)))
					continue
				}
				on[ref] = on[ref] || e["enabled"] == true
			}
			if e["action"] == dnsbl.NoAAAA && !named[ref] {
				errs = append(errs, at(place+"action", noAaaaSource.With()))
			}
			if name != "" && used[name] {
				errs = append(errs, at(place+"name", duplicateKey.With()))
			}
			used[name] = true
		}
	}
	for i, f := range items(values, "feeds") {
		switch url := f["url"].(string); {
		case !on[f["id"].(string)] || f["typed"] == true:
		case url == "":
			errs = append(errs, at(fmt.Sprintf("feeds[%d].url", i), urlRequired.With()))
		case strings.Contains(url, apiKeyMark):
			errs = append(errs, at(fmt.Sprintf("feeds[%d].url", i), apiKeyPlaceholder.With()))
		}
	}
	return errs
}

// maxTypedErrors is how many lines of one text a save refuses by name: a pasted file of another kind has thousands.
const maxTypedErrors = 20

// strictFeeds are the ids of the feeds of values that have a use which does not take every line: in an Exempt group, or with the action No AAAA.
func strictFeeds(values map[string]any) map[any]bool {
	ids := map[any]bool{}
	for _, g := range items(values, "groups") {
		for _, e := range items(g, "entries") {
			if e["kind"] == "feed" && (g["action"] == "Exempt" || e["action"] == dnsbl.NoAAAA) {
				ids[e["ref"]] = true
			}
		}
	}
	return ids
}

// ExemptBits are the shortest and the longest prefix length that an Exempt group of the type kind takes.
func ExemptBits(kind string) (lowest, highest int) {
	if kind == "ipv6" {
		return 32, 128
	}
	return 8, 32
}

// exemptSize is whether each network of the line value, an address, a network or a range, is within ExemptBits.
func exemptSize(value, kind string) bool {
	lowest, _ := ExemptBits(kind)
	if r, err := netipx.ParseIPRange(value); err == nil {
		return !slices.ContainsFunc(r.Prefixes(), func(p netip.Prefix) bool { return p.Bits() < lowest })
	}
	p, err := netip.ParsePrefix(value)
	return err != nil || p.Bits() >= lowest // the rest is an address
}

// checkTypedText refuses the lines that a typed feed cannot use, in a text that the change brings, and those that a use of the feed cannot take
// (strictFeeds), also when that use is new. A stored text is left alone, so that a line of before keeps no other setting from being saved.
func checkTypedText(before, after map[string]map[string]any) []FieldError {
	var errs []FieldError
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		stored, wasStrict, strict := map[any]map[string]any{}, strictFeeds(before["feeds/"+kind]), strictFeeds(after["feeds/"+kind])
		lowest, highest := ExemptBits(kind)
		for _, f := range items(before["feeds/"+kind], "feeds") {
			stored[f["id"]] = f
		}
		for i, f := range items(after["feeds/"+kind], "feeds") {
			was, content := stored[f["id"]], contentOf(kind, f)
			same := contentOf(kind, was) == content
			unchanged := same && f["text"] == was["text"]
			if f["text"] == "" || unchanged && (wasStrict[f["id"]] || !strict[f["id"]]) {
				continue
			}
			held := map[string]bool{} // the patterns and Adblock rules of before: one stands in no save's way, also with another description
			if old, _ := was["text"].(string); same {
				for _, l := range customsource.Read(old, content) {
					if pattern, ok := regexPattern(l.Value, content); ok {
						held[pattern] = true
					}
					if content == "dnsbl" {
						held[l.AdblockRule()] = true
					}
				}
			}
			refused := 0
			for _, l := range customsource.Read(f["text"].(string), content) {
				why := typedLine.With(l.Number, l.Value)
				switch l.Kind {
				case customsource.OtherFamily:
					why = typedOtherFamily.With(l.Number, l.Value)
				case customsource.ASNumber:
					why = typedASNumber.With(l.Number, l.Value)
				case customsource.Invalid:
				default:
					if content != "dnsbl" {
						why = nil
					} else if rule := l.AdblockRule(); held[rule] || !decider.IgnoredRule(rule) {
						why = nil
					}
					if pattern, ok := regexPattern(l.Value, content); ok && !held[pattern] {
						why = typedRegexRefusal(l.Number, pattern, after["dns"]["regexCap"] == true)
					}
				}
				if unchanged {
					why = nil
				}
				if l.Kind == customsource.Address && strict[f["id"]] && !exemptSize(l.Value, kind) {
					why = typedExemptSize.With(l.Number, lowest, highest, l.Value)
				}
				if content == "dnsbl" && strict[f["id"]] && l.Kind == customsource.Rule && !l.OneDomain() {
					why = noAaaaLine.With(l.Number, l.Value)
				}
				if why == nil {
					continue
				}
				if refused++; refused > maxTypedErrors {
					break
				}
				errs = append(errs, at(fmt.Sprintf("feeds/%s.feeds[%d].text", kind, i), why))
			}
		}
	}
	return errs
}

// regexPattern is the regular expression of a line of the content given: in a list of them, without its description, which follows a #; in a list
// of domains, that of an Adblock rule between slashes (issue #6787). ok is false for a line that has none.
func regexPattern(line, content string) (pattern string, ok bool) {
	switch content {
	case "regex":
		pattern, _ = regexrules.SplitRegexLine(line)
		return strings.TrimSpace(pattern), true
	case "dnsbl":
		return decider.RegexRulePattern(feedparse.RuleWithoutComment(line))
	}
	return "", false
}

// typedRegexRefusal is why the decider does not serve the pattern of a line of a text, with or without the 200-character limit, or nil.
func typedRegexRefusal(line int, pattern string, capped bool) *reason.Reason {
	_, err := regexrules.Compile(pattern, capped)
	switch {
	case err == nil:
		return nil
	case capped && utf8.RuneCountInString(pattern) > regexrules.REGEX_STATIC_LEN_CAP:
		return typedRegexTooLong.With(line, regexrules.REGEX_STATIC_LEN_CAP)
	}
	return typedRegex.With(line, err.Error())
}
