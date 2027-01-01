// Package feedbundle reads the bundle that https://github.com/pfBlockerNG/feeds releases: the catalog of feeds, the list
// scripts they need and the texts that describe them, in one signed file (issue #5692).
package feedbundle

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxFormat is the highest format of a bundle that this Core reads. The feeds repository raises it for a bundle that needs
// something an older Core lacks; a key that Core can ignore comes without a new format.
const maxFormat = 1

// signingKey is signing-key.pub.pem of the feeds repository.
var signingKey = func() ed25519.PublicKey {
	der, _ := base64.StdEncoding.DecodeString("MCowBQYDK2VwAyEA7ti3/82as5PTFEwfot9we/o17LqM+NX30GztJVe49Wg=")
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		panic(err)
	}
	return key.(ed25519.PublicKey)
}()

// Bundle is one release.
type Bundle struct {
	Version    string                       `json:"version"` // v<YYYY-MM-DD>.<N>.<commit>
	Catalog    jsontext.Value               `json:"catalog"`
	Categories jsontext.Value               `json:"categories"` // what the feeds block (#6106); nil: of a release before them
	Scripts    map[string]string            `json:"scripts"`    // by file name
	Texts      map[string]map[string]string `json:"texts"`      // by locale, then by the key the catalog names

	date   string
	number int
	names  Catalog
}

// after is whether b is newer than other, or other is nil. The commit has no order.
func (b *Bundle) after(other *Bundle) bool {
	return other == nil || cmp.Or(cmp.Compare(b.date, other.date), cmp.Compare(b.number, other.number)) > 0
}

// Catalog is what the settings of a firewall name in the catalog.
type Catalog struct {
	Renamed map[string]map[string][]string // the former names of each renamed field, by credential set and field
	Feeds   map[string]map[string]Source   // by kind (ipv4, ipv6 or dnsbl) and feed ID
}

// Source is where the catalog has a feed from, how it is asked for, and the list script that reads it.
type Source struct {
	URL                                  string   // {field} stands for a value of the credential set
	Mirrors                              []string // fallback addresses, tried in order after URL
	Credential, BasicUser, BasicPassword string   // the set, and its fields sent as Basic credentials
	Headers                              map[string]string
	Script                               string
}

// Names is the Catalog of the bundle.
func (b *Bundle) Names() Catalog {
	if b == nil {
		return Catalog{}
	}
	return b.names
}

// Open is the bundle in file: a line with the base64 Ed25519 signature of all that follows it, then a JSON object. A bundle
// that the feeds repository's key did not sign, or that this Core cannot use, is an error.
func Open(file []byte) (*Bundle, error) {
	line, payload, _ := bytes.Cut(file, []byte("\n"))
	if signature, err := base64.StdEncoding.DecodeString(string(line)); err != nil || !ed25519.Verify(signingKey, payload, signature) {
		return nil, errors.New("the signature does not match")
	}
	var head struct { // first, as a later format may change all the rest
		Format int `json:"format"`
	}
	if err := json.Unmarshal(payload, &head); err != nil {
		return nil, err
	}
	if head.Format < 1 || head.Format > maxFormat {
		return nil, fmt.Errorf("format %d is not one that this version reads (1 to %d)", head.Format, maxFormat)
	}
	b := &Bundle{}
	if err := json.Unmarshal(payload, b); err != nil {
		return nil, err
	}
	parts := versionForm.FindStringSubmatch(b.Version)
	if parts == nil {
		return nil, fmt.Errorf("version %q is not v<YYYY-MM-DD>.<N>.<commit>", b.Version)
	}
	b.date = parts[1]
	b.number, _ = strconv.Atoi(parts[2])
	var c catalog
	if err := json.Unmarshal(b.Catalog, &c); err != nil {
		return nil, err
	}
	var categories categories
	if b.Categories != nil {
		if err := json.Unmarshal(b.Categories, &categories); err != nil {
			return nil, err
		}
	}
	if err := b.check(c, categories); err != nil {
		return nil, err
	}
	b.names.Renamed = map[string]map[string][]string{}
	for id, set := range c.Credentials {
		for name, field := range set.Fields {
			if len(field.Was) > 0 {
				if b.names.Renamed[id] == nil {
					b.names.Renamed[id] = map[string][]string{}
				}
				b.names.Renamed[id][name] = field.Was
			}
		}
	}
	b.names.Feeds = map[string]map[string]Source{}
	for kind, groups := range c.kinds() {
		b.names.Feeds[kind] = map[string]Source{}
		for _, g := range groups {
			for _, f := range g.Feeds {
				for _, each := range append([]feed{f}, f.Alternate...) {
					if each.ID != "" {
						b.names.Feeds[kind][each.ID] = each.source()
					}
				}
			}
		}
	}
	return b, nil
}

// Newest is the newest valid bundle of the files at paths, or nil. Of two with the same date and number, it is the first.
func Newest(logf func(string, ...any), paths ...string) (newest *Bundle) {
	for i, path := range paths {
		file, err := read(path)
		if i > 0 && errors.Is(err, fs.ErrNotExist) {
			continue // only the first, the shipped copy, is always there
		}
		var b *Bundle
		if err == nil {
			b, err = Open(file)
		}
		if err != nil {
			logf("cannot use the feeds bundle %s: %v", path, err)
			continue
		}
		if b.after(newest) {
			newest = b
		}
	}
	return newest
}

// TextsFor is every text by its key, each from the first that has it of locale (pt_BR or pt-BR), its wider ones (pt), and
// English.
func (b *Bundle) TextsFor(locale string) map[string]string {
	texts := maps.Clone(b.Texts["en"])
	locale = strings.ReplaceAll(locale, "-", "_")
	for i := range locale {
		if locale[i] == '_' {
			maps.Copy(texts, b.Texts[locale[:i]])
		}
	}
	maps.Copy(texts, b.Texts[locale])
	return texts
}

// catalog is what Core checks of the catalog. docs/misc/feeds-catalog.md describes it.
type catalog struct {
	Credentials map[string]struct {
		Label    label  `json:"label"`
		Register string `json:"register"`
		Fields   map[string]struct {
			Label label    `json:"label"`
			Was   []string `json:"was"`
		} `json:"fields"`
	} `json:"credentials"`
	IPv4  map[string]group `json:"ipv4"`
	IPv6  map[string]group `json:"ipv6"`
	DNSBL map[string]group `json:"dnsbl"`
}

// kindDNSBL is the kind of the groups with the DNSBL categories. The other kinds share those of IP.
const kindDNSBL = "dnsbl"

// kinds is the groups of the catalog by their kind.
func (c catalog) kinds() map[string]map[string]group {
	return map[string]map[string]group{"ipv4": c.IPv4, "ipv6": c.IPv6, kindDNSBL: c.DNSBL}
}

type group struct {
	Description label   `json:"description"`
	Info        []label `json:"info"`
	Feeds       []feed  `json:"feeds"`
}

type feed struct {
	ID         string            `json:"id"` // "": of a release before feeds had one
	Header     string            `json:"header"`
	URL        string            `json:"url"`
	Mirrors    []string          `json:"mirrors"`
	Basic      [2]string         `json:"basic"` // the credential fields of the user and the password
	Headers    map[string]string `json:"headers"`
	Info       []label           `json:"info"`
	Website    string            `json:"website"`
	Contact    string            `json:"contact"`
	Delist     string            `json:"delist"`
	Donate     string            `json:"donate"`
	Register   string            `json:"register"`
	Status     string            `json:"status"`
	Script     string            `json:"script"`
	Credential string            `json:"credential"`
	Alternate  []feed            `json:"alternate"`
	// What the feed blocks and what is known of it (#6106), for the Feeds page.
	Categories        []string `json:"categories"`
	Method            string   `json:"method"`
	FirstPublished    string   `json:"first_published"`
	FirstPublishedURL string   `json:"first_published_url"`
	UpdateFrequency   string   `json:"update_frequency"`
	License           string   `json:"license"`
	LicenseURL        string   `json:"license_url"`
	CommercialUse     string   `json:"commercial_use"`
	Languages         []string `json:"languages"`
	IncludedIn        []string `json:"included_in"`
}

// categories is what the feeds of each kind block.
type categories struct {
	IP    []category `json:"ip"`
	DNSBL []category `json:"dnsbl"`
}

type category struct {
	ID          string `json:"id"`
	Label       label  `json:"label"`
	Description label  `json:"description"`
}

func (f feed) source() Source {
	return Source{URL: f.URL, Mirrors: f.Mirrors, Credential: f.Credential, BasicUser: f.Basic[0], BasicPassword: f.Basic[1], Headers: f.Headers, Script: f.Script}
}

type label struct {
	Key string `json:"i18n"`
}

var (
	versionForm = regexp.MustCompile(`^v(\d{4}-\d{2}-\d{2})\.([1-9]\d{0,8})\.[0-9a-f]{7}$`)
	word        = regexp.MustCompile(`^\w+$`)
	scriptName  = regexp.MustCompile(`^\w+\.star$`)
	shippedName = regexp.MustCompile(`^(ip|dnsbl)_(pre|post)_pfB_`)
	language    = regexp.MustCompile(`^[a-z]{2,3}$`)
	adminName   = regexp.MustCompile(`^(ip|dnsbl|hook)_`)
)

// check is the first reason not to use the bundle: something that would be a wrong file name, table name or link, or a name
// for nothing. The feeds repository checks more before it signs, and must refuse whatever is refused here.
func (b *Bundle) check(c catalog, categories categories) error {
	for name := range b.Scripts {
		if !scriptName.MatchString(name) || adminName.MatchString(name) && !shippedName.MatchString(name) {
			return fmt.Errorf("%q is not a name for a shipped script", name)
		}
	}
	var keys []label
	for id, set := range c.Credentials {
		if !link(set.Register) {
			return fmt.Errorf("%s: %q is not a link", id, set.Register)
		}
		keys = append(keys, set.Label)
		for _, field := range set.Fields {
			keys = append(keys, field.Label)
		}
	}
	for _, each := range slices.Concat(categories.IP, categories.DNSBL) {
		keys = append(keys, each.Label, each.Description)
	}
	for section, groups := range c.kinds() {
		known := categories.IP
		if section == kindDNSBL {
			known = categories.DNSBL
		}
		if len(groups) == 0 {
			return fmt.Errorf("%s: no group", section)
		}
		for name, g := range groups {
			if !word.MatchString(name) {
				return fmt.Errorf("%s: %q is not a group name", section, name)
			}
			if len(g.Feeds) == 0 {
				return fmt.Errorf("%s/%s: no feed", section, name)
			}
			keys = append(append(keys, g.Description), g.Info...)
			for _, f := range g.Feeds {
				if b.Categories != nil && len(f.Categories) == 0 {
					return fmt.Errorf("%s/%s: %s: no category", section, name, f.Header)
				}
				for _, id := range f.Categories {
					if !slices.ContainsFunc(known, func(c category) bool { return c.ID == id }) {
						return fmt.Errorf("%s/%s: %s: %q is not a category", section, name, f.Header, id)
					}
				}
				for i, each := range append([]feed{f}, f.Alternate...) {
					if i > 0 && len(each.Alternate) > 0 {
						return fmt.Errorf("%s/%s: %s: an alternate has no alternates of its own", section, name, each.Header)
					}
					if err := b.checkFeed(c, each, f.Status == "discontinued"); err != nil {
						return fmt.Errorf("%s/%s: %w", section, name, err)
					}
					keys = append(keys, each.Info...)
				}
			}
		}
	}
	for _, key := range keys {
		if _, ok := b.Texts["en"][key.Key]; !ok {
			return fmt.Errorf("no English text for %q", key.Key)
		}
	}
	return nil
}

func (b *Bundle) checkFeed(c catalog, f feed, discontinued bool) error {
	if !word.MatchString(f.Header) {
		return fmt.Errorf("%q is not a header", f.Header)
	}
	if !link(f.URL) || strings.HasPrefix(f.URL, "mailto:") {
		return fmt.Errorf("%s: %q is not a web address", f.Header, f.URL)
	}
	if len(f.Mirrors) > 0 {
		if f.Credential != "" || f.Basic[0] != "" || f.Basic[1] != "" || len(f.Headers) > 0 || login(f.URL) ||
			strings.Contains(f.URL, "_API_KEY_") {
			return fmt.Errorf("%s: a feed with credentials or headers has no mirrors", f.Header)
		}
		for i, m := range f.Mirrors {
			switch {
			case !link(m) || strings.HasPrefix(m, "mailto:"):
				return fmt.Errorf("%s: %q is not a web address", f.Header, m)
			case login(m):
				return fmt.Errorf("%s: the mirror %q has a login", f.Header, m)
			case m == f.URL || slices.Contains(f.Mirrors[:i], m):
				return fmt.Errorf("%s: %q is there twice", f.Header, m)
			}
		}
	}
	for _, l := range []string{f.Website, f.Contact, f.Delist, f.Donate, f.Register, f.FirstPublishedURL, f.LicenseURL} {
		if l != "" && !link(l) {
			return fmt.Errorf("%s: %q is not a link", f.Header, l)
		}
	}
	for _, code := range f.Languages {
		if !language.MatchString(code) {
			return fmt.Errorf("%s: %q is not a language", f.Header, code)
		}
	}
	if _, ok := b.Scripts[f.Script]; f.Script != "" && !ok {
		return fmt.Errorf("%s: %s is not a script of the bundle", f.Header, f.Script)
	}
	if _, ok := c.Credentials[f.Credential]; f.Credential != "" && !ok && !discontinued {
		return fmt.Errorf("%s: %s: no credential set has this ID", f.Header, f.Credential)
	}
	return nil
}

// login is whether l, a link, names a user.
func login(l string) bool {
	u, err := url.Parse(l)
	return err == nil && u.User != nil
}

// link is whether a GUI may put l in a link: a web or mail address, without a character that could end the attribute.
func link(l string) bool {
	u, err := url.Parse(l)
	if err != nil || strings.ContainsAny(l, "\"'<>`\\ \t\r\n") {
		return false
	}
	return u.Scheme == "mailto" || (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != ""
}
