// Package geoip converts a country database, MaxMind's GeoLite2 Country, IPinfo Lite or IP2Location LITE, into the country and continent lists pfBlockerNG's GeoIP
// aliases read (#4034): what the former PHP pfblockerng_uc_countries() wrote, and the per-country lists pfblockerng_get_countries()
// splits out of the continent files, and the geo-catalog, the data that pfblockerng_get_countries() writes into the pages
// (slice 5b).
package geoip

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
)

// Conversion is the former PHP pfblockerng_uc_countries() as the extra:dcc Extra runs it, without the pages.
type Conversion struct {
	DB     string    // the country database (GeoLite2-Country.mmdb, ipinfo_lite.mmdb, ip2location_lite.mmdb)
	CCDir  string    // the country folder ($pfb['ccdir']): a link to the generation published last
	LogDir string    // where maxmind_ver goes ($pfb['logdir'])
	Locale string    // the MaxMind locale (extras.maxmindLocale), or IPinfo or IP2Location
	Now    time.Time // the continent files' "Generated" stamp
	Log    io.Writer // the Extras log
	Errors io.Writer // a failure's lines; nil: Log
}

const (
	// IPinfo and IP2Location, as the Locale of a Conversion, say whose database it is: IPinfo Lite, or IP2Location LITE. Its lists have the
	// names of countries.json.
	IPinfo      = "ipinfo"
	IP2Location = "ip2location"
	// Lookup is the file of the country folder that holds the database its lists were made from, for the lookups (issue #291).
	Lookup = ".country.mmdb"
)

// lites are the databases that name a network's country alone, by their Locale.
var lites = map[string]string{IPinfo: "IPinfo Lite", IP2Location: "IP2Location LITE"}

// Provider is whose data the lists made with locale have.
func Provider(locale string) string {
	name, _, _ := strings.Cut(lites[locale], " ")
	return cmp.Or(name, "MaxMind")
}

// Lite tells such a database from MaxMind's.
func Lite(locale string) bool { return lites[locale] != "" }

//go:embed countries.json
var countriesJSON []byte

// known is every country Geonames.org lists, in its order.
var known = func() (list []knownCountry) {
	var rows [][4]string
	if err := json.Unmarshal(countriesJSON, &rows); err != nil {
		panic(err)
	}
	for _, r := range rows {
		id, err := strconv.ParseUint(r[0], 10, 32)
		if err != nil {
			panic(err)
		}
		list = append(list, knownCountry{uint32(id), r[1], r[2], r[3]})
	}
	return list
}()

type knownCountry struct {
	id                   uint32
	iso, name, continent string
}

// entry is the country's entry of the continent files.
func (k knownCountry) entry() *country {
	return &country{id: k.id, name: k.name, iso: []string{k.iso, k.iso + "_rep"}, continent: k.continent, continentEn: strings.ReplaceAll(k.continent, " ", "_")}
}

// topSpammers is the fixed Top Spammers group, in its order.
var topSpammers = []string{"CN", "RU", "JP", "UA", "GB", "DE", "BR", "FR", "IN", "TR",
	"IT", "KR", "PL", "ES", "VN", "AR", "CO", "TW", "MX", "CL"}

const proxyStem = "Proxy_and_Satellite"

// stemOf is the continent file of a continent code.
var stemOf = map[string]string{"AF": "Africa", "AN": "Antarctica", "AS": "Asia", "EU": "Europe", "NA": "North_America", "OC": "Oceania",
	"SA": "South_America"}

// logValueMax bounds a name of the database in a log line.
const logValueMax = 128

// place is a country or a continent of a record: a country has an ISO code, a continent a code.
type place struct {
	ID    uint32            `maxminddb:"geoname_id"`
	Code  string            `maxminddb:"code"`
	ISO   string            `maxminddb:"iso_code"`
	Names map[string]string `maxminddb:"names"` // by locale
}

// iso is the place's ISO code, "" when it is no country: a code goes into file names, so only two capital letters are one.
func (p place) iso() string {
	if p.ID == 0 || !isoCode(p.ISO) {
		return ""
	}
	return p.ISO
}

var isoCode = regexp.MustCompile(`^[A-Z]{2}$`).MatchString

// record is what the conversion reads of a record of the database.
type record struct {
	Continent  place `maxminddb:"continent"`
	Country    place `maxminddb:"country"`
	Registered place `maxminddb:"registered_country"`
	Traits     struct {
		Proxy     bool `maxminddb:"is_anonymous_proxy"`
		Satellite bool `maxminddb:"is_satellite_provider"`
	} `maxminddb:"traits"`
}

// located is a record with the lists that its networks go to.
type located struct {
	gid        uint64   // the country, or the continent of a network that has none
	iso        string   // the country's ISO code, or that continent's id
	owner      uint64   // proxy or satellite for such a network, else the registered country
	names      []string // the lists of an IPv4 network: of its country, and of the other country it is registered in
	registered bool     // it is registered in another country
	networks   int      // how many IPv4 networks have it
}

// The entries that are no country of the database: no geoname id is this large.
const (
	proxy = 1<<32 + iota
	satellite
	asia   = 6255147 // MaxMind's ids of the networks that it locates in a continent alone
	europe = 6255148
)

func locate(r record) *located {
	l := &located{gid: uint64(r.Country.ID), iso: r.Country.iso(), owner: uint64(r.Registered.ID)}
	if l.gid == 0 && (r.Continent.ID == asia || r.Continent.ID == europe) {
		l.gid, l.iso = uint64(r.Continent.ID), strconv.Itoa(int(r.Continent.ID))
	}
	prefix := ""
	switch {
	case r.Traits.Proxy:
		prefix, l.owner = "A1_", proxy
	case r.Traits.Satellite:
		prefix, l.owner = "A2_", satellite
	}
	reg := r.Registered.iso()
	switch {
	case l.iso != "":
		l.names = append(l.names, prefix+l.iso) // one with a prefix is listed under Proxy and Satellite (#4126)
	case prefix != "" && reg == "":
		l.names = append(l.names, prefix[:2])
	}
	if l.registered = reg != "" && r.Registered.ID != r.Country.ID; l.registered {
		l.names = append(l.names, prefix+reg+"_rep")
	}
	return l
}

// place locates a network of a database that names no registered country (lites) in the country of code, and makes the entry of that country.
// A code that Core does not know has no list.
func (cs countries) place(code string) *located {
	i := slices.IndexFunc(known, func(k knownCountry) bool { return k.iso == code })
	if i < 0 {
		return &located{}
	}
	k := known[i]
	cs[uint64(k.id)] = k.entry()
	return &located{gid: uint64(k.id), iso: k.iso, names: []string{k.iso}}
}

// country is an entry of the continent files.
type country struct {
	id                           uint32 // 0: it has none to show
	iso                          []string
	continent, name, continentEn string
	listed                       map[string]bool // the entries of iso, for addISO
}

// countries are the entries by geoname id, or by one of the constants above.
type countries map[uint64]*country

// addISO lists iso under the entry key once. An entry that is not there has no continent file.
func (cs countries) addISO(key uint64, iso string) {
	c := cs[key]
	if c == nil {
		return
	}
	if c.listed == nil {
		c.listed = map[string]bool{}
		for _, have := range c.iso {
			c.listed[have] = true
		}
	}
	if !c.listed[iso] {
		c.listed[iso] = true
		c.iso = append(c.iso, iso)
	}
}

// add makes the entry of the record's country, unless it is there or a name is missing. False refuses a name that the continent files, which
// split() reads line by line, or the geo-catalog, which is JSON, could not carry (#4127).
func (cs countries) add(r record, locale string) bool {
	id := uint64(r.Country.ID)
	name, continent := r.Country.Names[locale], r.Continent.Names[locale]
	if r.Country.iso() == "" || cs[id] != nil || name == "" || continent == "" {
		return true
	}
	for _, s := range []string{name, continent} {
		if strings.ContainsAny(s, "\r\n") || !utf8.ValidString(s) {
			return false
		}
	}
	cs[id] = &country{id: r.Country.ID, continent: continent, name: name, iso: []string{r.Country.ISO}, continentEn: stemOf[r.Continent.Code]}
	return true
}

// stage is the generation being built, file by file, before it is written to the staged folder.
type stage map[string][]byte

func (s stage) has(name string) bool         { _, ok := s[name]; return ok }
func (s stage) append(name string, b []byte) { s[name] = append(s[name], b...) }
func (s stage) truncate(name string)         { s[name] = []byte{} }
func (s stage) remove(name string)           { delete(s, name) }

func (c Conversion) log(format string, args ...any) {
	if c.Log != nil {
		fmt.Fprintf(c.Log, format, args...)
	}
}

func (c Conversion) fail(format string, args ...any) {
	if c.Errors != nil {
		c.Log = c.Errors
	}
	c.log(format, args...)
}

// refuse logs why the conversion publishes nothing.
func (c Conversion) refuse(why string) {
	c.fail(" [ %s UPDATE FAIL, %s, using previous Country code database ]\n", strings.ToUpper(Provider(c.Locale)), why)
}

// Run converts the database and publishes the new generation whole: the continent files, the per-country lists, Top
// Spammers, the ISO list (.geoip_isos), the geo-catalog (.geo_catalog), the locale (.geoip_locale) and the database itself (Lookup). False leaves the previous generation in place; maxmind_ver is written as the
// conversion goes, as today.
func (c Conversion) Run(ctx context.Context) bool {
	c.CCDir = filepath.Clean(c.CCDir) // a trailing slash would put the generations inside the live one
	for _, dir := range []string{c.LogDir, filepath.Dir(c.CCDir)} {
		os.MkdirAll(dir, 0o755)
	}
	c.log("Country code update Start\n")
	if db, err := filepath.EvalSymlinks(c.DB); err == nil {
		c.DB = db // the file itself: a hard link to a link is a link, on Linux
	}
	built, ok := c.build(ctx)
	if !ok || ctx.Err() != nil {
		return false
	}
	return c.publish(ctx, built)
}

// generationDir is a new generation's folder beside the country folder: .<name>.<pid>.<8 hex>, as staleSibling knows it.
func (c Conversion) generationDir() string {
	var id [4]byte
	rand.Read(id[:])
	return filepath.Join(filepath.Dir(c.CCDir),
		fmt.Sprintf(".%s.%d.%s", filepath.Base(c.CCDir), os.Getpid(), hex.EncodeToString(id[:])))
}

// read reads the whole database once: its countries, the records of the IPv4 networks in address order, and the networks of each list,
// one a line, by "<list>_v<family>". False logs why it cannot be used.
func (c Conversion) read(ctx context.Context) (cs countries, records []*located, lists map[string][]byte, ok bool) {
	const unreadable = "the database cannot be read"
	info, err := os.Stat(c.DB)
	if err != nil || !info.Mode().IsRegular() {
		c.refuse(unreadable)
		return
	}
	reader, err := maxminddb.Open(c.DB)
	if err != nil {
		c.refuse(unreadable)
		return
	}
	defer reader.Close()
	edition, lite := lites[c.Locale]
	if !lite && !slices.Contains(reader.Metadata.Languages, c.Locale) {
		c.refuse("no names in the language " + c.Locale)
		return
	}
	field := []any{"country_code"}
	if c.Locale == IP2Location {
		field = []any{"country", "iso_code"}
	}
	os.WriteFile(c.maxmindVer(), []byte(cmp.Or(edition, "MaxMind GeoLite2")+" Date/Time Stamp\nLast-Modified: "+
		info.ModTime().UTC().Format(time.DateTime)+"\n"), 0o644)

	cs, lists = countries{}, map[string][]byte{}
	seen := map[uintptr]*located{} // networks share records: each is decoded once
	byCode := map[string]*located{}
	open := joiner{}
	add := func(list string, network netip.Prefix) { write(lists, list, network) }
	if lite {
		add = func(list string, network netip.Prefix) { open.add(lists, list, network) }
	}
	n := 0
	for res := range reader.Networks() {
		if n++; n%4096 == 0 && ctx.Err() != nil {
			return
		}
		if res.Err() != nil { // a damaged tree: such a result has offset 0, which is a record's too
			c.refuse(unreadable)
			return
		}
		l := seen[res.Offset()]
		if l == nil && lite {
			var code string
			if res.DecodePath(&code, field...) != nil {
				c.refuse(unreadable)
				return
			}
			if l = byCode[code]; l == nil {
				l = cs.place(code)
				byCode[code] = l
				if l.iso == "" && code != "" {
					c.log(" Unknown country code [ %s ]\n", output.OneLine(code, logValueMax))
				}
			}
			seen[res.Offset()] = l
		}
		if l == nil {
			var r record
			if res.Decode(&r) != nil {
				c.refuse(unreadable)
				return
			}
			if !cs.add(r, c.Locale) {
				c.refuse("malformed name in " + filepath.Base(c.DB))
				return
			}
			l = locate(r)
			seen[res.Offset()] = l
		}
		network := res.Prefix()
		if network.Addr().Is4() {
			if l.networks == 0 {
				records = append(records, l)
			}
			l.networks++
			for _, name := range l.names {
				add(name+"_v4", network)
			}
		} else if l.iso != "" {
			add(l.iso+"_v6", network)
		}
	}
	for name, networks := range open {
		write(lists, name, networks...)
	}
	return cs, records, lists, true
}

func write(lists map[string][]byte, name string, networks ...netip.Prefix) {
	b := lists[name]
	for _, network := range networks {
		b = append(network.AppendTo(b), '\n')
	}
	lists[name] = b
}

// joiner makes one entry of the neighbouring networks of a list that are one network together: IPinfo Lite splits a country's networks by
// AS. It holds, by list, the networks that one that follows can still complete.
type joiner map[string][]netip.Prefix

// add adds the network that follows in address order, and writes those before it that nothing can complete any more.
func (j joiner) add(lists map[string][]byte, name string, network netip.Prefix) {
	j[name] = join(j[name], network, func(networks ...netip.Prefix) { write(lists, name, networks...) })
}

// join adds the network that follows in address order to open, the networks that one that follows can still complete, and returns open. It
// makes one of those that are one network together, and gives done those that nothing can complete any more.
func join(open []netip.Prefix, network netip.Prefix, done func(...netip.Prefix)) []netip.Prefix {
	for len(open) > 0 {
		last := open[len(open)-1]
		whole := netip.PrefixFrom(last.Addr(), last.Bits()-1).Masked()
		if !whole.Contains(network.Addr()) {
			done(open...)
			open = open[:0]
			break
		}
		if last.Bits() != network.Bits() {
			break
		}
		network, open = whole, open[:len(open)-1]
	}
	return append(open, network)
}

// maxmindVer is the file that shows the time of the database that was read last, also when the lists could not be made from it.
func (c Conversion) maxmindVer() string { return filepath.Join(c.LogDir, "maxmind_ver") }

// build is the conversion in memory: the generation's files (the ISO list as .geoip_isos, the geo-catalog as
// .geo_catalog), and whether every required file is there.
func (c Conversion) build(ctx context.Context) (stage, bool) {
	cs, records, lists, ok := c.read(ctx)
	if !ok {
		return nil, false
	}
	placed := false
	top := make([]*country, len(topSpammers))
	for _, id := range slices.Sorted(maps.Keys(cs)) { // the last id of a country names it in Top Spammers
		g := cs[id]
		placed = placed || g.continentEn != ""
		if i := slices.Index(topSpammers, g.iso[0]); i >= 0 {
			top[i] = g
		}
	}
	if !placed { // the lists would be published without the database's networks (#4125)
		c.refuse("no " + Provider(c.Locale) + " country has a continent file")
		return nil, false
	}

	cs[proxy] = &country{continent: "Proxy and Satellite", name: "Proxy", iso: []string{"A1"}, continentEn: proxyStem}
	cs[satellite] = &country{continent: "Proxy and Satellite", name: "Satellite", iso: []string{"A2"}, continentEn: proxyStem}
	cs[asia] = &country{continent: "Asia", name: "AA ASIA UNDEFINED", iso: []string{"6255147"}, continentEn: "Asia"}
	cs[europe] = &country{continent: "Europe", name: "AA EUROPE UNDEFINED", iso: []string{"6255148"}, continentEn: "Europe"}

	s := stage{}
	var isoList strings.Builder
	addProxies := func(list string) {
		cs.addISO(proxy, "A1_"+list)
		cs.addISO(satellite, "A2_"+list)
	}
	for _, k := range known {
		isoList.WriteString(k.iso + " [ " + k.name + " ]," + k.iso + "_rep [ " + k.name + " ],")
		if cs[uint64(k.id)] == nil {
			cs[uint64(k.id)] = k.entry()
			addProxies(k.iso + "_rep")
		}
		if Lite(c.Locale) { // it tells none of these: they are empty, so that a feed of one does not keep the networks of MaxMind's
			lists[k.iso+"_rep_v4"] = nil
			addProxies(k.iso)
		}
	}
	isoList.WriteString("Africa [Continent],Antarctica [Continent],Asia [Continent],Europe [Continent],North_America [Continent],Oceania [Continent]")
	isoList.WriteString(",South_America [Continent],Proxy_and_Satellite [GeoIP]")

	duplicates := 0
	inIPv4 := map[uint64]bool{}
	for _, l := range records {
		inIPv4[l.gid] = true
		if l.owner == proxy || l.owner == satellite {
			for _, name := range l.names {
				cs.addISO(l.owner, name)
			}
		}
		if l.registered {
			duplicates += l.networks
			cs.addISO(l.owner, l.names[len(l.names)-1])
		}
		if l.iso != "" {
			cs.addISO(l.gid, l.iso+"_rep")
			addProxies(l.iso + "_rep")
		}
	}
	for _, k := range known {
		if !inIPv4[uint64(k.id)] {
			addProxies(k.iso + "_rep")
		}
	}
	if duplicates != 0 {
		appendFile(c.maxmindVer(), fmt.Sprintf("Duplicate Represented IP4 Networks: %d\n", duplicates))
	}

	generated := "# Generated from " + cmp.Or(lites[c.Locale], "MaxMind Inc.") + " on: " + c.Now.Format(time.DateTime)
	for _, family := range []string{"4", "6"} {
		c.log(" Processing ISO IPv%s Continent/Country Data\n", family)
		c.continents(cs, top, s, lists, family, generated)
	}
	for _, family := range []string{"4", "6"} {
		for _, stem := range stemOf {
			if !s.has(stem + "_v" + family + ".txt") {
				return nil, false
			}
		}
	}
	s[".geo_catalog"] = c.split(s)
	s[".geoip_isos"] = []byte(isoList.String())
	s[".geoip_locale"] = []byte(c.Locale + "\n") // #3977: the locale the lists were built with; a changed one converts again
	return s, true
}

// continents writes one family's continent files, their countries in the order of their ids, and Top Spammers.
func (c Conversion) continents(cs countries, top []*country, s stage, lists map[string][]byte, family, generated string) {
	for _, g := range top {
		if g == nil {
			continue
		}
		name := "Top_Spammers_v" + family + ".info"
		if !s.has(name) {
			s.append(name, []byte(generated+"\n# Continent IPv"+family+
				": Top_Spammers\n# Continent en: Top_Spammers\n"))
		}
		for _, iso := range []string{g.iso[0], g.iso[0] + "_rep"} {
			if _, ok := lists[iso+"_v"+family]; ok || iso == g.iso[0] {
				s.append(name, fmt.Appendf(nil, "# Country: %s (%d)\n# ISO Code: %s\n# Total Networks: Top20\nTop20\n", g.name, g.id, iso))
			}
		}
	}
	// "<continent file>\x00<iso>" is set once written: a country under many geoname ids is written once.
	written := map[string]bool{}
	for _, key := range slices.Sorted(maps.Keys(cs)) {
		g := cs[key]
		if g.continentEn == "" {
			c.fail("\n Failed to create Continent file: %s", output.OneLine(g.continent, logValueMax))
			continue
		}
		name := g.continentEn + "_v" + family + ".txt"
		if !s.has(name) {
			s.append(name, []byte(generated+"\n# Continent IPv"+family+": "+
				g.continent+"\n# Continent en: "+g.continentEn+"\n"))
		}
		geoID := ""
		if g.id != 0 {
			geoID = fmt.Sprintf(" [%d]", g.id)
		}
		for _, iso := range g.iso {
			seenKey := name + "\x00" + iso
			if written[seenKey] {
				continue
			}
			written[seenKey] = true
			networks, ok := lists[iso+"_v"+family]
			total := "NA"
			if ok {
				total = strconv.Itoa(countLines(networks))
			}
			s.append(name, []byte("# Country: "+g.name+geoID+"\n# ISO Code: "+iso+"\n# Total Networks: "+total+"\n"))
			s.append(name, networks)
		}
		g.iso = g.iso[:1] // the represented ISOs are listed once, with IPv4
	}
}

var splitFiles = []struct{ cont, file string }{
	{"Africa", "Africa_v4.txt"}, {"Antarctica", "Antarctica_v4.txt"}, {"Asia", "Asia_v4.txt"},
	{"Europe", "Europe_v4.txt"}, {"North America", "North_America_v4.txt"}, {"Oceania", "Oceania_v4.txt"},
	{"South America", "South_America_v4.txt"}, {"Proxy and Satellite", "Proxy_and_Satellite_v4.txt"},
	{"Top Spammers", "Top_Spammers_v4.info"},
}

// split is pfblockerng_get_countries()'s pass over the continent files that writes each ISO's list
// ("<iso>_v<family>.txt") into the staged folder: a header starts an ISO's list afresh, its network lines follow, and a
// header with no networks ("Total Networks: 0" or "NA") leaves it empty. Top Spammers names lists, it writes none.
// An ISO code that is not a word is never a file name (#4034). iso() and add() let none through, so this is a second check.
// The same pass gathers what the continent pages and the Reputation tab list (#4034 slice 5b): it returns the
// geo-catalog, the data today's PHP writes into those pages as source code (see catalog).
// shortcut: a continent file is read as it stood when its pass began; PHP reads the open file, so a header naming that
// continent's own file could cut its pass short there. Only a forged header can name one.
func (c Conversion) split(s stage) []byte {
	pages := map[string]page{}
	counted := map[string]int{} // the lines of each list Top Spammers names, counted once
	var reputation []option
	var carried [2][]option // a family's options of a continent whose name is empty, which the next continent lists
	byKey := func(a, b option) int { return strings.Compare(a.sortKey(), b.sortKey()) }
	for _, sf := range splitFiles {
		continent, continentEn := "", "" // read from either family's file, as $continent and $continent_en are
		var lists [2][]option
		for f, family := range []string{"4", "6"} {
			name := strings.Replace(sf.file, "_v4", "_v"+family, 1)
			options := carried[f]
			carried[f] = nil
			add := func(country, iso string, networks int) {
				o := option{country, iso, networks}
				options = append(options, o)
				// The Reputation tab offers no proxy or satellite list of a country: the exclusion it feeds
				// compares a plain ISO code (#4149).
				proxy := strings.HasPrefix(iso, "A1_") || strings.HasPrefix(iso, "A2_")
				if family == "4" && !strings.Contains(iso, "_rep") && !proxy {
					reputation = append(reputation, o)
				}
			}
			if content, ok := s[name]; ok {
				isocode, country, total, complete := "", "", 0, false
				for raw := range bytes.Lines(content) {
					line := trim(string(raw))
					list := isocode + "_v" + family + ".txt"
					if !strings.HasPrefix(line, "#") {
						if word(isocode) {
							if sf.cont == "Top Spammers" {
								n, ok := counted[list]
								if !ok {
									n = countLines(s[list])
									counted[list] = n
								}
								total = n
							} else {
								total++
								if !empty(line) {
									s.append(list, []byte(line+"\n"))
								}
							}
						}
						complete = true
					} else {
						// The ISO a list closes is listed at the next header, when it is in the staged folder.
						if complete {
							if s.has(list) {
								add(country, isocode, total)
							}
							total, complete = 0, false
						}
						// A header is matched at the start of its line, where continents() writes it; today's PHP matches it
						// anywhere in a '#' line, so a country name holding header text forges one (#4127).
						if strings.HasPrefix(line, "# Continent IPv") {
							_, after, _ := strings.Cut(line, ":")
							continent = trim(strings.ReplaceAll(after, ":", ""))
						}
						if strings.HasPrefix(line, "# Continent en:") {
							_, after, _ := strings.Cut(line, ":")
							continentEn = trim(strings.ReplaceAll(after, ":", ""))
						}
						if strings.HasPrefix(line, "# Country: ") {
							country = strings.ReplaceAll(line, "# Country: ", "")
						}
						if strings.HasPrefix(line, "# ISO Code: ") {
							isocode = strings.TrimPrefix(line, "# ISO Code: ")
							list = isocode + "_v" + family + ".txt"
							if sf.cont != "Top Spammers" && word(isocode) {
								s.remove(list)
							}
						}
						if line == "# Total Networks: 0" || line == "# Total Networks: NA" {
							if word(isocode) {
								s.truncate(list)
							}
							complete = true
						}
					}
				}
				// The last line closes the last ISO, complete or not.
				if word(isocode) && s.has(isocode+"_v"+family+".txt") {
					add(country, isocode, total)
				}
			}
			if empty(continent) {
				// Today's PHP skips this family's list and does not clear its options: the next continent lists them. A
				// continent name that is empty once trimmed and its colons removed comes here.
				c.log("Continent data [ %s ] not found\n", sf.cont)
				carried[f] = options
				continue
			}
			if sf.cont != "Top Spammers" {
				slices.SortFunc(options, byKey)
			}
			lists[f] = options
		}
		if word(continentEn) { // the page is pfblockerng_<continent_en>.php; a later continent naming it again replaces it
			pages[continentEn] = page{continent, lists}
		}
	}
	slices.SortFunc(reputation, byKey)
	return catalog(pages, reputation)
}

// option is an entry of a continent page's country list or of the Reputation tab's, shown "<country> <iso> (<networks>)".
type option struct {
	country, iso string
	networks     int
}

// sortKey is the string today's PHP sorts the options by (sort(SORT_STRING)) before it cuts the key at its first "|".
func (o option) sortKey() string {
	return o.country + `|"` + o.iso + `" => "` + o.country + " " + o.iso + " (" + strconv.Itoa(o.networks) + `)"`
}

// page is a continent page: its continent name in the locale and its IPv4 and IPv6 country lists.
type page struct {
	continent string
	lists     [2][]option
}

// catalog is the geo-catalog resource body (docs/specs/go-updater-pipeline.md §7): JSON Lines in byte order, one row a
// line. A "page" row per continent page ({"kind", "page": its continent_en, "continent"}), a "country" row per entry of
// its lists ({"kind", "page", "family": 4 or 6, "position" from 1, "iso", "country", "networks"}), and a "reputation"
// row per entry of the Reputation tab's IPv4 list ({"kind", "position", "iso", "country", "networks"}). The Outpost apply
// renders the pages from it (#4037); today's PHP writes the same values into their source, where a quote in a name ends
// the string it sits in.
func catalog(pages map[string]page, reputation []option) []byte {
	var lines []string
	add := func(row any) { lines = append(lines, JSONMember(row)) }
	type countryRow struct {
		Kind     string `json:"kind"`
		Page     string `json:"page,omitempty"`
		Family   int    `json:"family,omitempty"`
		Position int    `json:"position"`
		ISO      string `json:"iso"`
		Country  string `json:"country"`
		Networks int    `json:"networks"`
	}
	for en, p := range pages {
		add(struct {
			Kind      string `json:"kind"`
			Page      string `json:"page"`
			Continent string `json:"continent"`
		}{"page", en, p.continent})
		for f, list := range p.lists {
			for i, o := range list {
				add(countryRow{"country", en, 4 + 2*f, i + 1, o.iso, o.country, o.networks})
			}
		}
	}
	for i, o := range reputation {
		add(countryRow{Kind: "reputation", Position: i + 1, ISO: o.iso, Country: o.country, Networks: o.networks})
	}
	// shortcut: a name over the resource store's 1 MiB member limit is written as it is, and publishing the catalog then
	// fails; the Core Updater that publishes it (#4038) reports that.
	slices.Sort(lines)
	return []byte(strings.Join(lines, "\n") + "\n")
}

// JSONMember is row as one resource member of a JSON Lines body: its JSON, with every control character escaped, as
// JSON escapes those below U+0020 and leaves DEL and the C1 controls as they are. Row holds strings and numbers: invalid
// UTF-8 in a string becomes U+FFFD, and nothing fails.
func JSONMember(row any) string {
	b, _ := json.Marshal(row)
	var line strings.Builder
	for _, r := range string(b) {
		if unicode.IsControl(r) {
			fmt.Fprintf(&line, `\u%04x`, r)
		} else {
			line.WriteRune(r)
		}
	}
	return line.String()
}

func appendFile(path, s string) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return
	}
	f.WriteString(s)
	f.Close()
}

// publish writes the generation into a folder of its own and makes it live in one step (#4140): a link to it is renamed
// over the country folder, so a reader sees the previous generation or this one whole, and a run killed at any point
// leaves one of them. All of it runs under the publication lock beside the link (.<name>.lock), which readers share
// from the cutover (#4038), so the cleanup that follows (every generation but this one, as MaxMind requires current data, #5907, and what
// interrupted publications left) never meets a generation still being written. A country folder that is still a real
// folder (an install from before #4140) is first set aside as a generation, and put back if the link cannot replace it.
func (c Conversion) publish(ctx context.Context, s stage) bool {
	parent, base := filepath.Dir(c.CCDir), filepath.Base(c.CCDir)
	lock, ok := publicationLock(ctx, filepath.Join(parent, "."+base+".lock"))
	if !ok {
		return false
	}
	defer lock.Close() // closing the file releases the lock
	genDir := c.generationDir()
	if os.Mkdir(genDir, 0o755) != nil {
		return false
	}
	for name, b := range s {
		if os.WriteFile(filepath.Join(genDir, name), b, 0o644) != nil {
			os.RemoveAll(genDir)
			return false
		}
	}
	if os.Link(c.DB, filepath.Join(genDir, Lookup)) != nil { // the share holds both, and the database is replaced by a rename only
		os.RemoveAll(genDir)
		return false
	}
	aside := ""
	if info, err := os.Lstat(c.CCDir); err == nil && info.Mode()&os.ModeSymlink == 0 {
		aside = c.generationDir()
		if os.Rename(c.CCDir, aside) != nil {
			os.RemoveAll(genDir)
			return false
		}
	}
	link := genDir + ".link"
	if os.Symlink(filepath.Base(genDir), link) != nil || rename(link, c.CCDir) != nil {
		os.Remove(link)
		if aside != "" && os.Rename(aside, c.CCDir) != nil {
			c.fail(" [ GeoIP publication failed, previous Country code database left at %s ]\n", aside)
		}
		os.RemoveAll(genDir)
		return false
	}
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if name := e.Name(); name != filepath.Base(genDir) && staleSibling(base, name) {
			os.RemoveAll(filepath.Join(parent, name))
		}
	}
	return true
}

// staleSibling reports whether name, beside the country folder base, is what a publication leaves: a generation
// (.<base>.<pid>.<8 hex>) or its link (.link), or today's PHP staged and set-aside folders (<base>.new.*, <base>.old.*).
func staleSibling(base, name string) bool {
	if rest, ok := strings.CutPrefix(name, "."+base+"."); ok {
		return generationID(strings.TrimSuffix(rest, ".link"))
	}
	for _, prefix := range []string{base + ".new.", base + ".old."} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			return generationID(rest)
		}
	}
	return false
}

// generationID reports whether s is getmypid() . '.' . bin2hex(random_bytes(4)).
var generationID = regexp.MustCompile(`^[0-9]+\.[0-9a-f]{8}$`).MatchString

// publicationLock is pfb_geoip_generation_publication_lock(): the lock file held exclusively, tried every 20 ms for up
// to 60 s as pfb_flock_bounded() does, or until ctx ends.
func publicationLock(ctx context.Context, path string) (*os.File, bool) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, true
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			return nil, false
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			f.Close()
			return nil, false
		}
	}
}

// rename moves the link over the country folder; a test watches it.
var rename = os.Rename
