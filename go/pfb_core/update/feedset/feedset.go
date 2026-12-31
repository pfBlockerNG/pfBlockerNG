// Package feedset reads the settings of shared feeds (issue #6119) as an Update uses them: each list that is parsed, once, and the groups
// with the lists that they use.
package feedset

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
)

// Origin is where the content of a list comes from.
type Origin string

const (
	Download Origin = "download"
	Typed    Origin = "typed"    // a Custom Source (issue #6130)
	Country  Origin = "country"  // the GeoIP data (issue #6124)
	ASN      Origin = "asn"      // the ASN data (issue #6124)
	Category Origin = "category" // the archive of a DNSBL Category provider (issue #6102)
)

// Set is what an Update works with: what is on, in settings order, IPv4 before IPv6 before DNSBL.
type Set struct {
	Lists  []*List // each once, by its first use
	Groups []Group
	Held   []*List // the feeds that are not downloaded again once they have a copy, and that no group uses: their files stay
}

// List is one parsed list, and what it is made from.
type List struct {
	Kind   string // ipv4, ipv6 or dnsbl
	Stem   string // names its files: a feed's id, or its data and scripts, with -v6 for ipv6, whose folder is that of ipv4
	Name   string // a feed's name, or that of its first use
	Origin Origin
	Base   string // the stem of the catalog feed that a variant was made from, "" for none
	Ref    string // a feed's id, a country's code, an AS number, or <provider>/<category>

	State   string   // enabled or hold
	Never   bool     // a download that is made once
	Format  string   // auto, regex or rsync
	Source  string   // the URL of a download, or the file of a category
	Mirrors []string // fallback URLs of a download, tried in order after Source
	Text    string   // of a typed feed
	Content string   // what a typed DNSBL feed is a list of: "regex" or "tlds", "" for domains and rules
	Names   bool     // the text has domain names, which are looked up

	SkipCertificateCheck, AllowOldTLS bool // how a download over https may be less safe (feedfetch.Request)

	Username, Password string // the download's own credentials
	// Credential is the credential set that a download names, "" for none. With one, Template is how it sends the set's values and Request
	// what the transfer sends (never logged or written). A Missing that is not nil names the fields that have no value, none when the set
	// does not exist: such a download has no request.
	Credential string
	Template   feedcred.Template
	Request    *feedcred.Request
	Missing    []string

	BindAddress, BindAddressV6 netip.Addr // the source addresses of the transfer; the zero value is none
	PreScript, PostScript      string     // file names

	Denies bool // a group uses it to deny, so the caps on regex rules hold
}

// Keeps reports whether l is not downloaded again once it has a copy.
func (l *List) Keeps() bool { return l.Never || l.State == "hold" }

// Sources are the addresses of a download, in the order Core tries them: Source, then Mirrors.
func (l *List) Sources() []string {
	if l.Source == "" {
		return nil
	}
	return append([]string{l.Source}, l.Mirrors...)
}

// LogName is what the logs call l: an IPv4 and an IPv6 feed can have one name.
func (l *List) LogName() string {
	return l.Name + map[string]string{"ipv4": "_v4", "ipv6": "_v6"}[l.Kind]
}

// ID names l beside the lists of the other types: <type>:<stem>, without the -v6 of an IPv6 list's files.
func (l *List) ID() string { return l.Kind + ":" + strings.TrimSuffix(l.Stem, "-v6") }

// Group is one group that is on.
type Group struct {
	Kind, Name, Action, ListClass string
	KeepsStates                   bool // States Removal is off
	CIDRLimit                     int  // the CIDR limit of an IPv4 group; 0 is none
	Uses                          []Use
}

// Use is one list in a group.
type Use struct {
	List *List
	Name string // what logs and reports call it in this group
	Mode string // of a DNSBL group: dnsbl.Feed's
}

var stem = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

// ValidStem reports whether s names files that stay in their folder.
func ValidStem(s string) bool { return stem.MatchString(s) }

// fileStem is the stem of the files of the list id of the type kind: the IPv6 lists are in the folder of the IPv4 ones.
func fileStem(kind, id string) string {
	if kind == "ipv6" {
		return id + "-v6"
	}
	return id
}

// Read is the Set of settings: feeds/<type> of settings.Production, credentials, and schedule for the category providers, whose
// archives are in blacklistDir.
func Read(settings map[string]map[string]any, blacklistDir string) Set {
	var set Set
	byID := map[string]*List{}
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		values := settings["feeds/"+kind]
		feeds := map[string]map[string]any{}
		for _, f := range list(values, "feeds") {
			feeds[text(f, "id")] = f
		}
		for _, g := range list(values, "groups") {
			group := Group{Kind: kind, Name: text(g, "name"), Action: text(g, "action"), ListClass: text(g, "listClass"),
				KeepsStates: g["statesRemoval"] == false, CIDRLimit: number(g, "cidrLimit")}
			if group.Action == "" || group.Action == "Disabled" {
				continue
			}
			for _, e := range list(g, "entries") {
				if e["enabled"] != true {
					continue
				}
				l := entryList(kind, e, feeds, settings, blacklistDir)
				if l == nil {
					continue
				}
				use := Use{Name: l.Name, Mode: text(e, "action")}
				if known := byID[l.ID()]; known != nil {
					l = known
				} else {
					byID[l.ID()] = l
					set.Lists = append(set.Lists, l)
				}
				l.Denies = l.Denies || use.Mode != "permit" && use.Mode != dnsbl.NoAAAA
				use.List = l
				group.Uses = append(group.Uses, use)
			}
			set.Groups = append(set.Groups, group)
		}
		for _, f := range list(values, "feeds") {
			if l := feedList(kind, f, settings["credentials"]); l.Keeps() && byID[l.ID()] == nil {
				set.Held = append(set.Held, l)
			}
		}
	}
	return set
}

// entryList is the list that the entry e of a group of the type kind uses, or nil: a category whose provider is off has none.
func entryList(kind string, e map[string]any, feeds map[string]map[string]any, settings map[string]map[string]any, blacklistDir string) *List {
	ref := text(e, "ref")
	if text(e, "kind") == "feed" {
		if f := feeds[ref]; f != nil {
			return feedList(kind, f, settings["credentials"])
		}
		return nil
	}
	l := &List{Kind: kind, Name: text(e, "name"), Origin: Origin(text(e, "kind")), Ref: ref, State: "enabled", Format: "auto",
		PreScript: text(e, "preScript"), PostScript: text(e, "postScript")}
	id := string(l.Origin) + "-" + ref
	if l.Origin == Category {
		provider, category, _ := strings.Cut(ref, "/")
		category = strings.ReplaceAll(category, "-", "_") // as the archive's files are written
		title := categoryTitle(settings["schedule"], provider)
		if title == "" {
			return nil
		}
		dir := filepath.Join(blacklistDir, provider)
		id, l.Source = "category-"+provider+"-"+category, filepath.Join(dir, provider+"_"+category)
		l.Name = title + "_" + category
		for n := 2; named(feeds, l.Name); n++ { // the lists of the DNSBL are told apart by their names
			l.Name = fmt.Sprintf("%s_%s_%d", title, category, n)
		}
	}
	if l.PreScript != "" || l.PostScript != "" { // another list than the same data without them
		sum := sha256.Sum256([]byte(l.PreScript + "\x00" + l.PostScript))
		id += "-" + hex.EncodeToString(sum[:4])
	}
	l.Stem = fileStem(kind, id)
	return l
}

func named(feeds map[string]map[string]any, name string) bool {
	for _, f := range feeds {
		if text(f, "name") == name {
			return true
		}
	}
	return false
}

// categoryTitle is the title of the DNSBL Category provider id, or "" when it is off or not there.
func categoryTitle(schedule map[string]any, id string) string {
	if schedule["categoryUpdates"] == true {
		for _, p := range list(schedule, "categoryProviders") {
			if text(p, "id") == id && p["selected"] == true {
				return text(p, "title")
			}
		}
	}
	return ""
}

func feedList(kind string, f, credentialSets map[string]any) *List {
	l := &List{Kind: kind, Stem: fileStem(kind, text(f, "id")), Name: text(f, "name"), Origin: Download, Ref: text(f, "id"), State: text(f, "state"), Format: text(f, "format"),
		Source: text(f, "url"), PreScript: text(f, "preScript"), PostScript: text(f, "postScript")}
	if base := text(f, "catalogFeed"); base != "" {
		l.Base = fileStem(kind, base)
	}
	if f["typed"] == true {
		l.Origin, l.Text = Typed, text(f, "text")
		if content := text(f, "content"); content != "domains" {
			l.Content = content
		}
		l.Names = customsource.HasNames(l.Text, kind)
		return l
	}
	l.Never = text(f, "updateFrequency") == "Never"
	l.SkipCertificateCheck, l.AllowOldTLS = f["skipCertificateCheck"] == true, f["allowOldTls"] == true
	for _, m := range list(f, "mirrors") {
		if u := text(m, "url"); u != "" {
			l.Mirrors = append(l.Mirrors, u)
		}
	}
	if set := text(f, "credential"); set != "" {
		request, missing := Rendered(f, credentialSets)
		l.Credential, l.Template, l.Request, l.Missing = set, Template(f), &request, missing
	} else {
		l.Username, l.Password = Credentials(text(f, "credentials"))
	}
	if addr, err := netip.ParseAddr(text(f, "bindAddress")); err == nil {
		l.BindAddress = addr
	}
	if addr, err := netip.ParseAddr(text(f, "bindAddressV6")); err == nil {
		l.BindAddressV6 = addr
	}
	return l
}
