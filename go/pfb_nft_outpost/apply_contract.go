package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The Outpost's side of the apply contract, version 2 (issue #4795): it reads Core's request and writes the result line as the
// PHP apply does (pfb_core_update_v2_request(), pfb_core_update_v2_result()). Core's side is go/pfb_core/update/apply, whose
// bounds, aliases and types this side shares; tests/core/fixtures/apply_contract_v2.json pins all three.

// accepted is a version 2 request as the apply reads it (decodeRequest): the validator's normal form, pfb_core_update_v2_request().
// Defaults are filled, generations stay the strings Core sent, each ip-set and ip-aggregate carries its alias, and each issue's
// message is bounded text as the apply keeps it.
type accepted struct {
	Trigger      string        `json:"trigger"`
	Scope        string        `json:"scope"`
	PendingToken *string       `json:"pendingToken"`       // nil for none, and for a token outside its rule (issue #4263)
	Settings     string        `json:"settings,omitempty"` // pfSense's alone (issue #5990): Core reads this platform's settings itself, and nothing here uses it
	Reload       bool          `json:"reload"`
	Lifecycle    *recorded     `json:"lifecycle"`
	Resources    []item        `json:"resources"`
	Removed      []item        `json:"removed"` // id and alias only
	DNSBL        *received     `json:"dnsbl"`
	Issues       []apply.Issue `json:"issues"`
}

// recorded is the install lifecycle a request carries (issue #4599).
type recorded struct {
	Lifecycle string  `json:"lifecycle"`
	PkgOp     *string `json:"pkgOp,omitempty"`
}

// item is one resource of an accepted request, or one removal (id and alias only). The geo-catalog has no alias, action,
// direction or entries; an alias_only resource has no direction.
type item struct {
	ID         string   `json:"id"`
	Alias      string   `json:"alias,omitempty"`
	Generation string   `json:"generation,omitempty"`
	Action     string   `json:"action,omitempty"`
	Direction  []string `json:"direction,omitempty"`
	Entries    *int     `json:"entries,omitempty"`
}

// received is the DNSBL object of an accepted request.
type received struct {
	Generation string        `json:"generation"`
	Groups     []apply.Group `json:"groups"`
	Regexes    *int          `json:"regexes,omitempty"`
}

var (
	resourceID   = regexp.MustCompile(`^(?:geo-catalog|dnsbl/[A-Za-z0-9_-]+|ip-(?:set|aggregate)/[A-Za-z0-9_-]+/ipv[46])$`)
	generation   = regexp.MustCompile(`^[0-9]{1,20}$`)
	groupName    = regexp.MustCompile(`^[A-Za-z0-9_]{1,128}$`)
	pendingToken = regexp.MustCompile(`^[\x21-\x7e]{1,64}$`)
	settingsText = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	issueField   = regexp.MustCompile(fmt.Sprintf(`^[\x20-\x7e]{1,%d}$`, apply.MaxField))
	fieldRule    = fmt.Sprintf("a string of 1 to %d printable ASCII characters", apply.MaxField)
)

// isResourceID is PHP's pfb_core_resource_id() grammar, at most 128 bytes: narrower than Core's resources.ValidID, which also
// takes temporary-actions and ip-holes.
func isResourceID(id string) bool { return len(id) <= 128 && resourceID.MatchString(id) }

// isGeneration is a string of 1 to 20 ASCII decimal digits that fits 64 bits ("007" is one).
func isGeneration(g string) bool {
	return generation.MatchString(g) && (len(g) < 20 || g <= "18446744073709551615")
}

// decodeRequest reads stdin as the apply's validator does (pfb_core_update_v2_request()): the request in its normal form, or the
// validator's reason, word for word, for refusing it, with a zero request. tests/core/fixtures/apply_contract_v2.json pins both
// sides.
func decodeRequest(stdin []byte) (a accepted, err error) {
	defer func() {
		if err != nil {
			a = accepted{}
		}
	}()
	if len(stdin) > apply.MaxRequest {
		return a, fmt.Errorf("the request is over %d bytes", apply.MaxRequest)
	}
	if !wellFormed(stdin) {
		return a, errors.New("the request is not one JSON object")
	}
	req, ok := fieldsOf(stdin)
	if !ok {
		return a, errors.New("the request is not one JSON object")
	}
	if v, ok := integer(req.get("version")); !ok || v != apply.Version {
		return a, errors.New("the request is not of version 2")
	}
	if err := req.known("the request", "version", "trigger", "scope", "pendingToken", "settings", "reload", "lifecycle",
		"resources", "removed", "dnsbl", "issues"); err != nil {
		return a, err
	}
	if a.Trigger, err = choose(req.get("trigger"), "trigger", []string{"scheduled", "manual", "apply", "retry"}, ""); err != nil {
		return a, err
	}
	if a.Scope, err = choose(req.get("scope"), "scope", []string{"ip", "dnsbl", "both"}, "both"); err != nil {
		return a, err
	}
	if t, ok := text(req.get("pendingToken")); ok && pendingToken.MatchString(t) {
		a.PendingToken = &t
	}
	if raw := req.get("settings"); !isNull(raw) {
		if a.Settings, ok = text(raw); !ok || !settingsText.MatchString(a.Settings) {
			return a, errors.New("settings is not a string of base64 characters")
		}
	}
	if raw := req.get("reload"); !isNull(raw) {
		if a.Reload, ok = boolean(raw); !ok {
			return a, errors.New("reload is not a boolean")
		}
	}
	if raw := req.get("lifecycle"); !isNull(raw) {
		if a.Lifecycle, ok = lifecycle(raw); !ok {
			return a, errors.New("lifecycle is not an install lifecycle")
		}
	}

	resources, err := list("resources", req.get("resources"))
	if err != nil {
		return a, err
	}
	removed, err := list("removed", req.get("removed"))
	if err != nil {
		return a, err
	}
	if len(resources)+len(removed) > apply.MaxIDs {
		return a, fmt.Errorf("resources and removed hold more than %d ids together", apply.MaxIDs)
	}
	seen := map[string]bool{}
	claim := func(at string, raw json.RawMessage) (id, alias string, err error) {
		id, ok := text(raw)
		switch {
		case !ok || !isResourceID(id):
			return "", "", fmt.Errorf("%s is not a resource id", at)
		case strings.HasPrefix(id, "dnsbl/"):
			return "", "", fmt.Errorf("%s names a dnsbl resource, which pfB-DNS fetches itself", at)
		}
		alias, ok = apply.Alias(id)
		switch {
		case !ok && id != "geo-catalog":
			return "", "", fmt.Errorf("%s maps to no alias", at)
		case seen[id]:
			return "", "", fmt.Errorf("%s appears twice in resources and removed", at)
		}
		seen[id] = true
		return id, alias, nil
	}
	a.Resources = []item{}
	for i, raw := range resources {
		if a.Resources, err = resource(a.Resources, fmt.Sprintf("resources[%d]", i), raw, claim); err != nil {
			return a, err
		}
	}
	a.Removed = []item{}
	for i, raw := range removed {
		id, alias, err := claim(fmt.Sprintf("removed[%d]", i), raw)
		if err != nil {
			return a, err
		}
		a.Removed = append(a.Removed, item{ID: id, Alias: alias})
	}
	if raw := req.get("dnsbl"); !isNull(raw) {
		if a.DNSBL, err = dnsbl(raw); err != nil {
			return a, err
		}
	}
	issues, err := list("issues", req.get("issues"))
	if err != nil {
		return a, err
	}
	a.Issues = []apply.Issue{}
	stages := []string{"download", "script", "parse", "dedup", "apply"}
	for i, raw := range issues {
		at := fmt.Sprintf("issues[%d]", i)
		o, err := object(at, raw, "resource", "stage", "code", "message", "credential")
		if err != nil {
			return a, err
		}
		var is apply.Issue
		for _, f := range []struct {
			name, what string
			to         *string
			valid      func(string) bool
		}{
			{"resource", fieldRule, &is.Resource, issueField.MatchString},
			{"stage", "one of " + strings.Join(stages, ", "), &is.Stage, func(s string) bool { return slices.Contains(stages, s) }},
			{"code", fieldRule, &is.Code, issueField.MatchString},
			{"message", "a string", &is.Message, func(string) bool { return true }},
		} {
			s, ok := text(o.get(f.name))
			if !ok || !f.valid(s) {
				return a, fmt.Errorf("%s.%s is not %s", at, f.name, f.what)
			}
			*f.to = s
		}
		is.Message = phpText(is.Message, false)
		if raw := o.get("credential"); !isNull(raw) {
			if is.Credential, err = missingCredential(at+".credential", raw); err != nil {
				return a, err
			}
		}
		a.Issues = append(a.Issues, is)
	}
	return a, nil
}

// resource appends the resource at to items, or says why the validator refuses it.
func resource(items []item, at string, raw json.RawMessage, claim func(string, json.RawMessage) (string, string, error)) ([]item, error) {
	o, ok := fieldsOf(raw)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", at)
	}
	if err := o.known(at, "id", "generation", "action", "direction", "entries"); err != nil {
		return nil, err
	}
	id, alias, err := claim(at+".id", o.get("id"))
	if err != nil {
		return nil, err
	}
	if alias == "" {
		for _, f := range []string{"action", "direction", "entries"} {
			if !isNull(o.get(f)) {
				return nil, fmt.Errorf("%s has the field %q, which geo-catalog does not take", at, f)
			}
		}
	}
	g, ok := text(o.get("generation"))
	if !ok || !isGeneration(g) {
		return nil, fmt.Errorf("%s.generation is not a decimal string that fits 64 bits", at)
	}
	it := item{ID: id, Alias: alias, Generation: g}
	if alias == "" {
		return append(items, it), nil
	}
	it.Action, ok = text(o.get("action"))
	if !ok || !slices.Contains([]string{"deny", "permit", "match", "alias_only"}, it.Action) {
		return nil, fmt.Errorf("%s.action is not one of deny, permit, match, alias_only", at)
	}
	if it.Action != "alias_only" && strings.HasPrefix(id, "ip-aggregate/") {
		return nil, fmt.Errorf("%s.action is not alias_only, the action of every ip-aggregate", at)
	}
	direction := o.get("direction")
	switch {
	case it.Action == "alias_only" && !isNull(direction):
		return nil, fmt.Errorf("%s has the field \"direction\", which an alias_only resource does not take", at)
	case it.Action != "alias_only":
		var d []string
		if direction[0] != '[' || json.Unmarshal(direction, &d) != nil || !slices.ContainsFunc([][]string{{"ingress"}, {"egress"},
			{"ingress", "egress"}, {"egress", "ingress"}}, func(w []string) bool { return slices.Equal(d, w) }) {
			return nil, fmt.Errorf("%s.direction is not a non-empty list of distinct ingress, egress", at)
		}
		it.Direction = d
	}
	n, ok := integer(o.get("entries"))
	if !ok || n < 0 {
		return nil, fmt.Errorf("%s.entries is not a non-negative integer", at)
	}
	it.Entries = &n
	return append(items, it), nil
}

// dnsbl is the request's DNSBL object, or the validator's reason for refusing it.
func dnsbl(raw json.RawMessage) (*received, error) {
	o, err := object("dnsbl", raw, "generation", "groups", "regexes")
	if err != nil {
		return nil, err
	}
	g, ok := text(o.get("generation"))
	if !ok || !isGeneration(g) {
		return nil, errors.New("dnsbl.generation is not a decimal string that fits 64 bits")
	}
	if o.get("groups")[0] != '[' {
		return nil, errors.New("dnsbl.groups is not a list")
	}
	var regexes *int
	if raw := o.get("regexes"); !isNull(raw) {
		n, ok := integer(raw)
		if !ok || n < 0 {
			return nil, errors.New("dnsbl.regexes is not a non-negative integer")
		}
		regexes = &n
	}
	groups, err := list("dnsbl.groups", o.get("groups"))
	if err != nil {
		return nil, err
	}
	d := &received{Generation: g, Groups: []apply.Group{}, Regexes: regexes}
	names := map[string]bool{}
	for i, raw := range groups {
		at := fmt.Sprintf("dnsbl.groups[%d]", i)
		o, err := object(at, raw, "name", "entries", "changed")
		if err != nil {
			return nil, err
		}
		var grp apply.Group
		if grp.Name, ok = text(o.get("name")); !ok || !groupName.MatchString(grp.Name) {
			return nil, fmt.Errorf("%s.name is not a DNSBL group name", at)
		}
		if grp.Entries, ok = integer(o.get("entries")); !ok || grp.Entries < 0 {
			return nil, fmt.Errorf("%s.entries is not a non-negative integer", at)
		}
		if grp.Changed, ok = boolean(o.get("changed")); !ok {
			return nil, fmt.Errorf("%s.changed is not a boolean", at)
		}
		if names[grp.Name] {
			return nil, fmt.Errorf("%s.name appears twice", at)
		}
		names[grp.Name] = true
		d.Groups = append(d.Groups, grp)
	}
	return d, nil
}

// lifecycle is an install lifecycle as pfb_resync_lifecycle_read() reads it, with no other member.
func lifecycle(raw json.RawMessage) (*recorded, bool) {
	o, ok := fieldsOf(raw)
	if !ok || slices.ContainsFunc(o.keys, func(k string) bool { return k != "lifecycle" && k != "pkgOp" }) {
		return nil, false
	}
	if l, ok := text(o.get("lifecycle")); !ok || l != "install" {
		return nil, false
	}
	r := &recorded{Lifecycle: "install"}
	if raw := o.get("pkgOp"); !isNull(raw) {
		op, ok := text(raw)
		if !ok || !slices.Contains(apply.PkgOps(), op) {
			return nil, false
		}
		r.PkgOp = &op
	}
	return r, true
}

// choose is a field that is one of allowed, def when it is absent or null.
func choose(raw json.RawMessage, field string, allowed []string, def string) (string, error) {
	v, ok := def, def != ""
	if !isNull(raw) {
		v, ok = text(raw)
	}
	if !ok || !slices.Contains(allowed, v) {
		return "", fmt.Errorf("%s is not one of %s", field, strings.Join(allowed, ", "))
	}
	return v, nil
}

// list is a JSON list of at most apply.MaxEntries values, absent or null being empty; the bound is checked once the list is split
// into raw entries, before any entry is decoded.
func list(field string, raw json.RawMessage) ([]json.RawMessage, error) {
	if isNull(raw) {
		return nil, nil
	}
	var l []json.RawMessage
	if raw[0] != '[' || json.Unmarshal(raw, &l) != nil {
		return nil, fmt.Errorf("%s is not a list", field)
	}
	if len(l) > apply.MaxEntries {
		return nil, fmt.Errorf("%s holds more than %d entries", field, apply.MaxEntries)
	}
	return l, nil
}

// missingCredential is the credential set an issue names, with its fields without a value.
func missingCredential(at string, raw json.RawMessage) (c apply.MissingCredential, err error) {
	o, err := object(at, raw, "set", "fields")
	if err != nil {
		return c, err
	}
	c.Fields = []string{}
	var ok bool
	if c.Set, ok = text(o.get("set")); !ok || !issueField.MatchString(c.Set) {
		return c, fmt.Errorf("%s.set is not %s", at, fieldRule)
	}
	if isNull(o.get("fields")) {
		return c, fmt.Errorf("%s.fields is not a list", at)
	}
	names, err := list(at+".fields", o.get("fields"))
	if err != nil {
		return c, err
	}
	for i, raw := range names {
		name, ok := text(raw)
		if !ok || !issueField.MatchString(name) {
			return c, fmt.Errorf("%s.fields[%d] is not %s", at, i, fieldRule)
		}
		c.Fields = append(c.Fields, name)
	}
	return c, nil
}

// object is the object at, with no field but known, or the validator's reason.
func object(at string, raw json.RawMessage, known ...string) (fields, error) {
	o, ok := fieldsOf(raw)
	if !ok {
		return fields{}, fmt.Errorf("%s is not an object", at)
	}
	return o, o.known(at, known...)
}

// fields is a JSON object as PHP decodes it: its keys in the order each first appears, and the last value of each.
type fields struct {
	keys   []string
	values map[string]json.RawMessage
}

// get is the value of key, null when it is absent.
func (o fields) get(key string) json.RawMessage {
	if v, ok := o.values[key]; ok {
		return v
	}
	return json.RawMessage("null")
}

// known refuses the first key that is not one of known.
func (o fields) known(what string, known ...string) error {
	for _, k := range o.keys {
		if !slices.Contains(known, k) {
			return fmt.Errorf("%s has the unknown field %s", what, phpJSON(k, true))
		}
	}
	return nil
}

// fieldsOf reads raw, well formed (wellFormed), as one object; ok is false for any other value.
func fieldsOf(raw json.RawMessage) (fields, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return fields{}, false
	}
	o := fields{values: map[string]json.RawMessage{}}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return fields{}, false
		}
		k := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return fields{}, false
		}
		if _, ok := o.values[k]; !ok {
			o.keys = append(o.keys, k)
		}
		o.values[k] = v
	}
	return o, true
}

// wellFormed is whether b is one JSON value, white space around it, that PHP's json_decode() reads at depth 8: valid UTF-8,
// no unpaired surrogate escape, no key that starts with NUL (an invalid property name), and at most seven levels of objects
// and lists.
func wellFormed(b []byte) bool {
	if !utf8.Valid(b) || !json.Valid(b) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	// A number out of a float's range is no error here (PHP reads INF): a field that must be a string refuses it for that field's
	// reason, and a field that is ignored, such as a pending token that is not a string, ignores it.
	dec.UseNumber()
	type level struct{ object, keyNext bool } // an open object or list; whether an object's next token is a key
	var open []level
	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return pairedSurrogates(b)
		}
		if err != nil {
			return false
		}
		if t == json.Delim('}') || t == json.Delim(']') {
			open = open[:len(open)-1]
			continue
		}
		if n := len(open); n > 0 && open[n-1].object {
			if open[n-1].keyNext && strings.HasPrefix(t.(string), "\x00") {
				return false
			}
			open[n-1].keyNext = !open[n-1].keyNext
		}
		if t == json.Delim('{') || t == json.Delim('[') {
			if open = append(open, level{object: t == json.Delim('{'), keyNext: true}); len(open) > 7 {
				return false
			}
		}
	}
}

// pairedSurrogates is whether every \uD800 to \uDFFF escape in b's strings is a high surrogate followed by a low one.
func pairedSurrogates(b []byte) bool {
	in := false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			in = !in
		case in && c == '\\':
			i++
			if b[i] != 'u' {
				continue
			}
			u, _ := strconv.ParseUint(string(b[i+1:i+5]), 16, 16)
			i += 4
			switch {
			case u >= 0xdc00 && u <= 0xdfff:
				return false
			case u >= 0xd800 && u <= 0xdbff:
				if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
					return false
				}
				l, _ := strconv.ParseUint(string(b[i+3:i+7]), 16, 16)
				if l < 0xdc00 || l > 0xdfff {
					return false
				}
				i += 6
			}
		}
	}
	return true
}

func isNull(raw json.RawMessage) bool { return string(raw) == "null" }

// text is raw as a JSON string.
func text(raw json.RawMessage) (string, bool) {
	var s string
	if raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func boolean(raw json.RawMessage) (bool, bool) {
	return string(raw) == "true", string(raw) == "true" || string(raw) == "false"
}

// integer is raw as PHP's json_decode() reads an integer: a number without fraction or exponent that fits 64 bits (larger,
// it reads a float).
func integer(raw json.RawMessage) (int, bool) {
	n, err := strconv.Atoi(string(raw))
	return n, err == nil
}

// phpText is a message as the apply keeps it (pfb_core_update_v2_message()): a "?" per run of invalid UTF-8 (mb_scrub(): one per
// maximal invalid subpart; the contract leaves the count open), a space per run of Cc, U+2028, U+2029, sanitize, a cut to 1,024
// bytes (escaped: as the result line escapes them) never inside a character, sanitize again. \p{C}: Go's Unicode, not PCRE's.
func phpText(s string, escaped bool) string {
	var b strings.Builder
	run := false
	for _, r := range strings.ToValidUTF8(s, "?") {
		if unicode.Is(unicode.Cc, r) || r == '\u2028' || r == '\u2029' {
			if !run {
				b.WriteByte(' ')
			}
			run = true
			continue
		}
		run = false
		b.WriteRune(r)
	}
	t := sanitize(b.String())
	if len(t) > apply.MaxMessage {
		cut := apply.MaxMessage
		for !utf8.RuneStart(t[cut]) {
			cut--
		}
		t = t[:cut]
	}
	if escaped && len(phpJSON(t, false))-2 > apply.MaxMessage {
		n := 0
		for i, r := range t {
			if n += len(phpJSON(string(r), false)) - 2; n > apply.MaxMessage {
				t = t[:i]
				break
			}
		}
	}
	return sanitize(t)
}

// sanitize is pfb_sanitize_text() of valid UTF-8: every \p{C} character removed, then \p{Z} trimmed at both ends (tabs and the
// rest of PHP's trim() are \p{C}, already removed).
func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z) { // \p{C}, unassigned included
			return -1
		}
		return r
	}, s)
	return strings.TrimFunc(s, func(r rune) bool { return unicode.Is(unicode.Z, r) })
}

// phpJSON is s as PHP's json_encode() writes a string: non-ASCII as \u escapes (lower-case, a surrogate pair beyond the BMP),
// the short escapes of PHP, and "/" escaped unless JSON_UNESCAPED_SLASHES (slash false). s is valid UTF-8.
func phpJSON(s string, slash bool) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\' || r == '/' && slash:
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r < 0x80:
			b.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// report is what an apply reports on its one result line (writeResult). A nil flag is not said.
type report struct {
	Applied        []appliedAt // in the order written
	Removed        []string
	ChangedAliases []string
	IPChanged      *bool
	DNSBLChanged   *bool
	ReloadLaunched *bool
	Failed         []apply.Failure
}

// appliedAt is one applied resource: its id and the generation string the request gave.
type appliedAt struct{ ID, Generation string }

// shortened is every failure message of a line that would be longer than apply.MaxLine.
const shortened = "left out to fit the result line"

var aliasName = regexp.MustCompile(`^pfB_[A-Za-z0-9_]{1,27}$`)

// writeResult is r as pfb_core_update_v2_result() writes it: {"version":2,...}, a newline, printable ASCII, fields in fixed
// order, empty or unsaid ones left out; failure messages bounded and counted escaped, each longer than shortened becoming it if
// the line passes apply.MaxLine. A report outside the contract, or not fitting even so, gets the apply's refusal, word for word.
func writeResult(r report) ([]byte, error) { return writeLine(r, apply.MaxLine) }

// writeLine is writeResult with a line of at most most bytes: no report within the contract's bounds reaches apply.MaxLine once
// its failure messages are shortened, so its final check, a defence only, is tested with a smaller bound.
func writeLine(r report, most int) ([]byte, error) {
	bound := func(field string, n, most int) error {
		if n > most {
			return fmt.Errorf("%s holds more than %d entries", field, most)
		}
		return nil
	}
	if err := bound("applied", len(r.Applied), apply.MaxEntries); err != nil {
		return nil, err
	}
	for _, a := range r.Applied {
		if !apply.Handled(a.ID) || !isGeneration(a.Generation) {
			return nil, errors.New("applied is not a map of resource id to generation")
		}
	}
	for _, l := range []struct {
		field, what string
		ids         []string
		most        int
		valid       func(string) bool
	}{{"removed", "resource ids", r.Removed, apply.MaxEntries, apply.Handled}, {"changedAliases", "alias names", r.ChangedAliases, apply.MaxIDs, aliasName.MatchString}} {
		if err := bound(l.field, len(l.ids), l.most); err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(l.ids, func(s string) bool { return !l.valid(s) }) {
			continue
		}
		return nil, fmt.Errorf("%s is not a list of %s", l.field, l.what)
	}
	if err := bound("failed", len(r.Failed), apply.MaxEntries); err != nil {
		return nil, err
	}
	failed := make([]apply.Failure, len(r.Failed))
	for i, f := range r.Failed {
		switch {
		case !apply.Handled(f.ID):
			return nil, fmt.Errorf("failed[%d].id is not a resource id", i)
		case f.Stage != "fetch" && f.Stage != "apply":
			return nil, fmt.Errorf("failed[%d].stage is not one of fetch, apply", i)
		}
		failed[i] = apply.Failure{ID: f.ID, Stage: f.Stage, Message: phpText(f.Message, true)}
	}
	var ids []string
	for _, a := range r.Applied {
		ids = append(ids, a.ID)
	}
	ids = append(ids, r.Removed...)
	for _, f := range r.Failed {
		ids = append(ids, f.ID)
	}
	switch {
	case len(ids) > apply.MaxIDs:
		return nil, fmt.Errorf("applied, removed and failed hold more than %d ids together", apply.MaxIDs)
	case len(slices.Compact(slices.Sorted(slices.Values(ids)))) != len(ids):
		return nil, errors.New("an id appears more than once in applied, removed and failed")
	case len(slices.Compact(slices.Sorted(slices.Values(r.ChangedAliases)))) != len(r.ChangedAliases):
		return nil, errors.New("changedAliases holds an alias more than once")
	}
	line := r.line(failed)
	if len(line) > most && len(failed) > 0 {
		short := len(phpJSON(shortened, false))
		for i, f := range failed {
			if len(phpJSON(f.Message, false)) > short {
				failed[i].Message = shortened
			}
		}
		line = r.line(failed)
	}
	if len(line) > most {
		return nil, fmt.Errorf("the report does not fit one result line of %d bytes, even with its failure messages shortened", most)
	}
	return line, nil
}

// line is r's result line, with failed as its failures, as PHP's json_encode() writes it with JSON_UNESCAPED_SLASHES.
func (r report) line(failed []apply.Failure) []byte {
	var b strings.Builder
	b.WriteString(`{"version":2`)
	strs := func(field string, l []string) {
		if len(l) == 0 {
			return
		}
		fmt.Fprintf(&b, `,"%s":[`, field)
		for i, s := range l {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(phpJSON(s, false))
		}
		b.WriteByte(']')
	}
	if len(r.Applied) > 0 {
		b.WriteString(`,"applied":{`)
		for i, a := range r.Applied {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(phpJSON(a.ID, false) + ":" + phpJSON(a.Generation, false))
		}
		b.WriteByte('}')
	}
	strs("removed", r.Removed)
	strs("changedAliases", r.ChangedAliases)
	for _, f := range []struct {
		field string
		value *bool
	}{{"ipChanged", r.IPChanged}, {"dnsblChanged", r.DNSBLChanged}, {"reloadLaunched", r.ReloadLaunched}} {
		if f.value != nil {
			fmt.Fprintf(&b, `,"%s":%t`, f.field, *f.value)
		}
	}
	if len(failed) > 0 {
		b.WriteString(`,"failed":[`)
		for i, f := range failed {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"id":%s,"stage":%s,"message":%s}`, phpJSON(f.ID, false), phpJSON(f.Stage, false), phpJSON(f.Message, false))
		}
		b.WriteByte(']')
	}
	b.WriteString("}\n")
	return []byte(b.String())
}
