package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
	"go4.org/netipx"
)

// IPSets is the group-level part of stage 12 and stages 13 to 16 of the Update loop (docs/specs/go-updater-pipeline.md §3):
// each IP group's set from its feeds' parsed lists, the continent sets of stage 11 and DNSBLIP, through ipset.Pipeline for
// the deny class (per-feed stage of a changed feed, recompute, pMax, the Exempt groups), the canonical set per group and family,
// the selected Uber unions (ADR-11), and their publication as ip-set/<group>/<family> and ip-aggregate/<class>/<family>.
//
// Departures from today: no placeholder (#4038 owner question 1), so an empty list and an empty set have no member and
// an enabled group whose lists hold nothing is published empty; members are published in apply.Member's spelling, a row
// it refuses left out with an issue; a continent's set is taken after the recompute, as every other set (today the GeoIP
// block writes its mirror before the recompute). The pipeline's state is Core's own (StateDir); the lists the Outpost's
// pages read are copies of it, and a continent's list stays the GeoIP stage's.
type IPSets struct {
	FeedDirs map[string]string // the feed folder of each kind, ipv4 and ipv6, holding <name>.parsed.ip (feedrun)
	Folders  map[string]string // the folder of each list class, deny, permit, match and native: <name>.txt for the Outpost
	StateDir string            // Core's own: ipsets.state, the pipeline's state from one Update to the next
	Store    *resources.Store
	Geo      ipset.GeoLookup // the country lookup of dMax and of a feed's reputation stage (CountryLookup); nil: none
	// GeoRelease is the build time of Geo's database: each release of each provider has its own (issue #5907).
	GeoRelease uint
}

// IPInput is what one Update hands the IP sets.
type IPInput struct {
	// Settings are the snapshot's projections: feeds/ipv4, feeds/ipv6, policy/ip and ingest.
	Settings map[string]map[string]any
	// Changed are the feeds the per-feed stage parsed this Update: the stems of their files.
	Changed map[string]bool
	GeoSets []GeoSet // stage 11's continent sets
	// DNSBLIP are the DNSBLIP_v4 and _v6 lists (sub-slice 9g fills it), each a set the loop builds and a list like a feed's:
	// joined after its family's groups and custom lists, which is where today's pass puts it in the recompute's member order
	// ($pfb['existing'], pfblockerng_apply.inc:1833-1844) and in the IP stage (:3710, :4411). nil is not supplied: the prune
	// then leaves the DNSBLIP lists of the class folders alone; non-nil (empty when DNSBLIP is off) lets it remove them.
	DNSBLIP []GeoSet
	// DNSBLIPOnly is a dnsbl Update's (issue #4564), which supplies no GeoSets: DNSBLIP's sets alone are built, published or
	// removed, and DNSBLIP's lists alone are written or pruned. No IP feed's list is read and the pipeline's state is neither
	// resumed nor saved, so the sets lose what the Exempt groups hold (with a deny action) but are deduplicated against no other list: no other set
	// is applied with them.
	DNSBLIPOnly bool
	// Holes are the live temporary IP unlocks (issues #1508, #4716): each Deny set, and the set of the table one names, is
	// published without its address unless GeoIP or a Custom Source of the set holds it (punched).
	Holes []IPHole
	// Refused are the aliases that the last apply reported as failed (issue #5214).
	Refused map[string]bool
}

// IPOut is what the IP sets published.
type IPOut struct {
	Resources []apply.Resource // every ip-set and ip-aggregate the store holds now, in id order
	Removed   []string         // every ip-set and ip-aggregate the store holds as removed, in id order
	Issues    []apply.Issue
	Closing   *ipset.Sanity // the closing pass's verdict, nil when it did not run: the closing report's
	NoCountry []string      // the sets of country lists that hold no network, by id, in the order of the groups
	Countries bool          // no list rests on a Reputation step that had no country lookup; false for DNSBLIPOnly, which reads none
}

// ipList is one list of a set: its names, its text, whether the GeoIP stage built it, and whether it changed.
type ipList struct {
	// name is the list's in the state and in the class folders. It is <group>.<feed>_v4 or _v6, as each group has a list
	// of its own of a feed: no other list has a dot in its name.
	name, text      string
	stem            string // names the files of the parsed list, which every group reads
	cidr            int    // the CIDR limit of its group (issue #6119), 0 for none
	geo, changed    bool
	custom, dnsblip bool
	resolved        bool // a Custom Source of domain names
	country         bool // a GeoIP row
}

// kind is how De-Duplication, Reputation and the Exempt groups treat the list.
func (l ipList) kind() ipset.Kind {
	switch {
	case l.resolved:
		return ipset.ResolvedCustom
	case l.custom:
		return ipset.TypedCustom
	}
	return ipset.FeedList
}

// ipGroup is one set before publication.
type ipGroup struct {
	group, family, class, action string
	generated                    bool // a continent or DNSBLIP: its id wins over a configured group's
	keepsStates                  bool // States Removal is off
	lists                        []ipList
	uses                         []feedset.Use // what the settings make the lists from, and
	from                         any           // what else decides them (setInputs)
	refused                      []string      // the rows left out of lists (withoutRefused)
}

// noCountry tells a set that has country lists, and no other list with a network, when none of them has one either.
func (g ipGroup) noCountry() bool {
	return !slices.ContainsFunc(g.lists, func(l ipList) bool { return l.text != "" }) &&
		slices.ContainsFunc(g.lists, func(l ipList) bool { return l.geo || l.country })
}

const ipStateName = "ipsets.state"

// ipState is ipsets.state: the deny members in their order, a digest of each one's list and of the policy they were built
// under, and the pipeline's state.
type ipState struct {
	Order  []string          `json:"order"`
	Inputs map[string]string `json:"inputs"`
	Policy string            `json:"policy"`
	Snap   map[string]string `json:"snap"`
	Deny   map[string]string `json:"deny"`
	Master []string          `json:"master"`

	MatchRep     map[string]string `json:"matchRep,omitempty"`
	MatchRepDRep bool              `json:"matchRepDRep,omitempty"`
	MatchExempt  string            `json:"matchExempt,omitempty"`

	// Geo is false when a list may rest on a Reputation step that had no country lookup. A state saved before issue #5159 does
	// not say, which is no.
	Geo bool `json:"geo"`
	// GeoRelease is the IPSets.GeoRelease that the last recompute of every list used; a state saved before issue #5907 has none.
	GeoRelease uint `json:"geoRelease,omitempty"`
}

var classes = []string{"deny", "permit", "match", "native"}

// Build builds and publishes every IP set of the snapshot, or DNSBLIP's alone with in.DNSBLIPOnly. An id the store held
// under ip-set/ or ip-aggregate/ (with in.DNSBLIPOnly: under DNSBLIP's prefix) that no group of this Update holds is removed.
// A store that fails a write fails Build; the sets published before stay published.
func (s IPSets) Build(ctx context.Context, in IPInput) (IPOut, error) {
	var out IPOut
	for _, dir := range []string{s.FeedDirs["ipv4"], s.FeedDirs["ipv6"], s.Folders["deny"], s.Folders["permit"],
		s.Folders["match"], s.Folders["native"], s.StateDir} {
		if !filepath.IsAbs(dir) {
			return out, fmt.Errorf("the IP sets need every folder given as an absolute path, not %q", dir)
		}
	}
	policy := in.Settings["policy/ip"]
	cfg := ipset.PipelineConfig{Settings: reputationSettings(policy)}
	cfg.Dup, cfg.Agg, cfg.Geo = flag(policy, "dedup"), flag(policy, "aggregate"), s.Geo
	for family, holes := range map[string]**string{"ipv4": &cfg.SuppV4, "ipv6": &cfg.SuppV6} {
		text, err := exemptions(in.Settings, family, s.FeedDirs[family])
		if err != nil {
			return out, err
		}
		if text != "" {
			*holes = &text
		}
	}

	groups, err := s.groups(in, cfg.Agg, &out)
	if err != nil {
		return out, err
	}
	var st ipState
	if !in.DNSBLIPOnly {
		st = s.loadState()
	}
	var order, changed []string
	inputs := map[string]string{}
	for i, g := range groups {
		if g.class != "deny" {
			continue
		}
		// a table that did not load stands in for no other one, while its own set yields as before; the digest says so too, so that a
		// refusal that begins or ends recomputes the lists
		scope, action := scopeOf(g.action, i), g.action
		if alias, _ := apply.Alias("ip-set/" + g.group + "/" + g.family); in.Refused[alias] && scope.Group == "" {
			scope.Group, action = strconv.Itoa(i), action+" refused"
		}
		for _, l := range g.lists {
			cfg.Feeds = append(cfg.Feeds, ipset.PipelineFeed{Name: l.name, Alias: strconv.Itoa(i), Text: l.text, Prepared: l.geo,
				NoSuppress: l.geo, Scope: scope, Kind: l.kind(), Country: l.geo || l.country})
			order = append(order, l.name)
			// a change the caller did not name (an Update that failed before its state was saved) is found here, and so is a
			// member whose processing flags changed with its list unchanged (a feed that became a custom list, or whose group's
			// action did): the recompute that one changed member starts covers every list. A state saved before issues #5552 and #5862
			// knows no kind and no country, so its lists are recomputed
			if inputs[l.name] = digestOf(fmt.Sprintf("prepared=%t country=%t kind=%d action=%s group=%q\n", l.geo, l.country, l.kind(), action, g.group) + l.text); l.changed || st.Inputs[l.name] != inputs[l.name] {
				changed = append(changed, l.name)
			}
		}
	}
	// A member that came, left or moved changes the recompute's ownership, which follows the member order, and a policy
	// change changes every member's processing: every member is changed. A lost state has no order, so the first Update and
	// the one after a loss build every member. Today's pass waits for a feed change or a Force Reload after a policy change.
	settings := cfg.Settings
	settings.Geo = nil
	// "table-merge" names how the lists are made: a state saved before issue #5132, and so before #5128 and #5129, is recomputed
	policyDigest := digestOf(fmt.Sprintf("table-merge %+v %q %q", settings, deref(cfg.SuppV4), deref(cfg.SuppV6)))
	// the last case: "Without the country database" and "A new country database" in docs/misc/architecture-notes.md
	if !slices.Equal(order, st.Order) || policyDigest != st.Policy ||
		s.Geo != nil && (!st.Geo || st.GeoRelease != s.GeoRelease) && cfg.NeedsCountry() {
		changed = order
	}
	p := ipset.ResumePipeline(cfg, ipset.State{Snap: st.Snap, Deny: st.Deny, Master: st.Master, MatchRep: st.MatchRep, MatchRepDRep: st.MatchRepDRep, MatchExempt: st.MatchExempt})
	pass := p.Pass(changed, nil)
	out.Closing = pass.Closing
	switch {
	case pass.NoCountry:
		st.Geo = false
	case s.Geo != nil && len(changed) == len(order):
		st.Geo, st.GeoRelease = true, s.GeoRelease
	}
	out.Countries = st.Geo && !in.DNSBLIPOnly
	next := p.State()
	matches := matchLists(next.MatchRep, next.MatchExempt)
	if !in.DNSBLIPOnly {
		// before the state forgets them; the new ones are written after it names them: no failure leaves a file it does not know
		if err := s.removeMatchLists(matchLists(st.MatchRep, st.MatchExempt), matches); err != nil {
			return out, err
		}
		if err := s.saveState(ipState{Order: order, Inputs: inputs, Policy: policyDigest, Snap: next.Snap, Deny: next.Deny, Master: next.Master,
			MatchRep: next.MatchRep, MatchRepDRep: next.MatchRepDRep, MatchExempt: next.MatchExempt, Geo: st.Geo, GeoRelease: st.GeoRelease}); err != nil {
			return out, err
		}
	}

	// Each set's lists as they stand after the recompute and the Exempt groups.
	final := map[string]map[string]string{} // class: list name: text
	for _, c := range classes {
		final[c] = map[string]string{}
	}
	bodies := make([][]string, len(groups))
	for i, g := range groups {
		if g.class == "deny" {
			for _, l := range g.lists {
				final["deny"][l.name] = next.Deny[l.name]
			}
			bodies[i] = pass.Canonical[strconv.Itoa(i)+"_"+short(g.family)]
			continue
		}
		var all string
		for _, l := range g.lists {
			final[g.class][l.name] = l.text
			all += l.text
		}
		bodies[i] = ipset.Canonical(all)
	}
	for _, g := range groups {
		for _, l := range g.lists {
			if !l.geo { // a continent's list is the GeoIP stage's
				if err := writeList(filepath.Join(s.Folders[g.class], l.name+".txt"), final[g.class][l.name]); err != nil {
					return out, err
				}
			}
		}
	}
	if err := s.prune(final, in.DNSBLIP != nil, in.DNSBLIPOnly); err != nil {
		return out, err
	}
	if !in.DNSBLIPOnly {
		if err := s.pruneOriginals(final, feedset.Read(in.Settings, ""), in.DNSBLIP != nil); err != nil {
			return out, err
		}
		if err := s.writeMatchLists(matches); err != nil {
			return out, err
		}
	}
	claims, heldIDs := claimIDs(groups)
	if err := s.writeListGroups(groups, claims, in.DNSBLIPOnly); err != nil {
		return out, err
	}
	if err := s.writeReputation(groups, claims, final["deny"], cfg.Settings, in.DNSBLIPOnly); err != nil { // blocking does not wait for it
		out.Issues = append(out.Issues, apply.Issue{Resource: "ip-set/feeds", Stage: "apply", Code: "reputation_not_recorded", Message: err.Error()})
	}
	if err := s.writeListsDigest(); err != nil {
		return out, err
	}

	type pub struct {
		id      string
		members []string
		meta    map[string]any
	}
	var pubs []pub
	publish := func(set FirewallSet, merge bool, built, refused, kept []string) error {
		meta := map[string]any{"action": set.Action, "listClass": set.class}
		if set.Direction != nil {
			meta["direction"] = set.Direction
		}
		body, err := punched(built, set.Family, set.Resource, in.Holes, kept, meta)
		if err != nil {
			return err
		}
		nets := networks(&out, set.Resource, set.Family, slices.Concat(body, refused))
		if merge { // the lists' networks together (issue #5132); after networks, so that none merges with a refused one
			nets = ipset.Merge(nets)
		}
		rows := make([]string, len(nets))
		for i, n := range nets {
			rows[i] = apply.Spell(n)
		}
		slices.Sort(rows)
		pubs = append(pubs, pub{set.Resource, slices.Compact(rows), meta})
		return nil
	}
	for _, c := range claims {
		g := groups[c.group]
		switch {
		case in.DNSBLIPOnly && !g.generated && !c.byLoop:
			// published by no dnsbl Update, nor removed, as it holds its id: a group stored as DNSBLIP keeps its set (#4593)
		case !c.ok:
			out.Issues = append(out.Issues, apply.Issue{Resource: "ip-set/" + g.group + "/" + g.family, Stage: "apply",
				Code: "set_unpublishable", Message: "the group's name maps to no alias the Outpost can load"})
		case c.taken:
			msg := "another group of this family takes this id; the group is not published"
			if c.byLoop {
				msg = "a set the Core Updater builds itself takes this id; the group is not published"
			}
			out.Issues = append(out.Issues, apply.Issue{Resource: c.set.Resource, Stage: "apply", Code: "set_id_taken", Message: msg})
		default:
			if g.noCountry() {
				out.NoCountry = append(out.NoCountry, c.set.Resource)
			}
			if err := publish(c.set, cfg.Agg, bodies[c.group], g.refused, s.kept(g)); err != nil {
				return out, err
			}
		}
	}
	if !in.DNSBLIPOnly {
		for _, set := range aggregateSets(policy) {
			var lists []ipset.Feed
			for name, text := range final[set.class] {
				lists = append(lists, ipset.Feed{Name: name, Text: text})
			}
			var refused, kept []string
			for _, g := range groups {
				if g.class == set.class && g.family == set.Family {
					refused = append(refused, g.refused...)
					kept = append(kept, s.kept(g)...)
				}
			}
			u := ipset.Union(ipset.Family(short(set.Family)), cfg.Agg, "", lists)
			if err := publish(set, true, u.Aggregate, refused, kept); err != nil {
				return out, err
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return out, err
	}
	published := map[string]bool{}
	for _, p := range pubs {
		g, err := s.Store.Publish(p.id, p.members, p.meta)
		if err != nil {
			return out, fmt.Errorf("%s: %w", p.id, err)
		}
		published[p.id] = true
		r := apply.Resource{ID: p.id, Generation: g, Action: p.meta["action"].(string), Entries: len(p.members)}
		r.Direction, _ = p.meta["direction"].([]string)
		out.Resources = append(out.Resources, r)
	}
	slices.SortFunc(out.Resources, func(a, b apply.Resource) int { return strings.Compare(a.ID, b.ID) })
	prefixes := []string{"ip-aggregate/", "ip-set/"}
	if in.DNSBLIPOnly {
		prefixes = []string{apply.DNSBLIPPrefix}
	}
	for _, prefix := range prefixes {
		current, err := s.Store.IDs(prefix)
		if err != nil {
			return out, err
		}
		removed, err := s.Store.RemovedIDs(prefix)
		if err != nil {
			return out, err
		}
		for _, id := range current {
			if _, held := heldIDs[id]; !held && !published[id] { // an aggregate is published, held by no group
				if err := s.Store.Remove(id); err != nil {
					return out, err
				}
				removed = append(removed, id)
			}
		}
		slices.Sort(removed)
		out.Removed = append(out.Removed, removed...)
	}
	return out, nil
}

// reputationSettings are the Reputation settings of policy/ip.
func reputationSettings(policy map[string]any) ipset.Settings {
	var cc []string
	for _, r := range rows(policy["countryWhitelist"]) {
		cc = append(cc, str(r, "code"))
	}
	return ipset.Settings{Rep: flag(policy, "max"), DRep: flag(policy, "dMax"), PRep: flag(policy, "pMax"),
		Max: num(policy, "maxLimit"), DMax: num(policy, "dMaxLimit"), PMax: num(policy, "pMaxLimit"),
		CC: strings.Join(cc, ","), CCWhite: str(policy, "countryWhitelistAction"), CCBlack: str(policy, "countryBlacklistAction")}
}

// kept are the files of g's GeoIP and Custom Sources, which no unlock opens, a resolved one included. Build has written them.
func (s IPSets) kept(g ipGroup) []string {
	var files []string
	for _, l := range g.lists {
		if l.geo || l.custom {
			files = append(files, filepath.Join(s.Folders[g.class], l.name+".txt"))
		}
	}
	return files
}

// groups are the sets of the snapshot, IPv4 then IPv6: per family the continents in the package's order, then the
// groups in config order (each group's feed rows, then its custom list), then DNSBLIP, as today's pass registers them.
func (s IPSets) groups(in IPInput, agg bool, res *IPOut) ([]ipGroup, error) {
	var out []ipGroup
	for _, kind := range []string{"ipv4", "ipv6"} {
		geoGroup := func(g GeoSet, dnsblip bool) error {
			text, err := readList(g.Path)
			if err != nil {
				return err
			}
			if dnsblip {
				if kind == "ipv6" { // a list an earlier parse wrote, which an ip Update reuses, may still hold '::' (issue #4469)
					text = withoutUnspecified(text)
				}
				text = cidrLimited(text, cidrLimit(in.Settings["ingest"], kind))
			}
			group := generatedGroup(g)
			text, group.refused = withoutRefused(text, kind)
			// As the pipeline does with an IPv4 Deny feed: what De-Duplication and Reputation do with the other lists rests on it.
			// DNSBLIP goes through that stage itself, which counts its own rows first.
			if agg && !dnsblip && kind == "ipv4" && g.ListClass == "deny" {
				text = lines(ipset.CIDRAggregate(text))
			}
			group.lists = []ipList{{name: g.Alias, text: text, geo: !dnsblip, changed: g.Changed, dnsblip: dnsblip}}
			out = append(out, group)
			return nil
		}
		for _, g := range in.GeoSets {
			if g.Family == kind && slices.Contains(classes, g.ListClass) {
				if err := geoGroup(g, false); err != nil {
					return nil, err
				}
			}
		}
		for _, g := range configuredGroups(in.Settings, kind) {
			named := g.lists
			g.lists = nil
			if in.DNSBLIPOnly { // no list of it is read: it holds its id alone (issue #4564)
				named = nil
			}
			for _, l := range named {
				text, err := readList(filepath.Join(s.FeedDirs[kind], l.stem+".parsed.ip"))
				if err != nil {
					return nil, err
				}
				text, refused := withoutRefused(cidrLimited(text, l.cidr), kind)
				l.text, l.changed = text, in.Changed[l.stem]
				g.refused = append(g.refused, refused...)
				g.lists = append(g.lists, l)
			}
			out = append(out, g)
		}
		for _, g := range in.DNSBLIP {
			if g.Family == kind && slices.Contains(classes, g.ListClass) {
				if err := geoGroup(g, true); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

// withoutRefused is a list's text without the rows whose network the address guard refuses, and those rows, which the publication
// reports. Read with the others, one would stand in for real rows in De-Duplication, take those it merges with along when it is
// refused, and come out of what an Exempt group opens in pieces that are published (issue #5132).
func withoutRefused(text, family string) (string, []string) {
	var refused []string
	for line := range strings.Lines(text) {
		if row := strings.TrimSuffix(line, "\n"); apply.Unpublished(row, family) {
			refused = append(refused, strings.Clone(row)) // not a part of the whole text, which would stay in memory with it
		}
	}
	if refused == nil {
		return text, nil
	}
	var b strings.Builder
	for line := range strings.Lines(text) {
		if !apply.Unpublished(strings.TrimSuffix(line, "\n"), family) {
			b.WriteString(line)
		}
	}
	return b.String(), refused
}

// generatedGroup is the group of a set the loop builds itself, without its list.
func generatedGroup(g GeoSet) ipGroup {
	return ipGroup{group: g.Group, family: g.Family, class: g.ListClass, action: g.Action, generated: true, keepsStates: g.KeepsStates}
}

// configuredGroups are the groups of feeds/<family> that build a set, in config order, each with its lists by name: its feed
// rows, then its custom list. A group that is Disabled, has no list class or has neither a feed row nor a custom list
// builds no set.
func configuredGroups(settings map[string]map[string]any, family string) []ipGroup {
	var out []ipGroup
	for _, group := range feedset.Read(settings, "").Groups {
		if group.Kind != family || !slices.Contains(classes, group.ListClass) || len(group.Uses) == 0 {
			continue
		}
		g := ipGroup{group: group.Name, family: family, class: group.ListClass, action: group.Action, keepsStates: group.KeepsStates}
		limit := cidrLimit(settings["ingest"], family)
		if group.CIDRLimit > 0 && flag(settings["ingest"], "reservedFilter") {
			limit = group.CIDRLimit
		}
		g.uses, g.from = group.Uses, limit
		var typed []ipList
		for _, u := range group.Uses {
			l := ipList{name: g.group + "." + u.Name + "_" + short(family), stem: u.List.Stem}
			switch u.List.Origin {
			case feedset.Typed:
				l.custom, l.resolved = true, u.List.Names
				typed = append(typed, l)
				continue
			case feedset.Country:
				l.country = true
			case feedset.Download: // an AS number is blocked whole, as a country is (issue #6124)
				l.cidr = limit
			}
			g.lists = append(g.lists, l)
		}
		g.lists = append(g.lists, typed...)
		out = append(out, g)
	}
	return out
}

// feedName is the name of the feed that the list name of a set was made from, with its family.
func feedName(name string) string { return name[strings.LastIndexByte(name, '.')+1:] }

// prune deletes each list of a class folder that no list of that class names now, as today's orphan prune does
// (pfblockerng_apply.inc:1962-2035, the <folder>/<name>.txt of a header $pfb['existing'] no longer holds). A continent's list
// is the GeoIP stage's and is left to it.
func (s IPSets) prune(final map[string]map[string]string, dnsblip, only bool) error {
	for class, lists := range final {
		files, err := filepath.Glob(filepath.Join(s.Folders[class], "*.txt"))
		if err != nil {
			return err
		}
		for _, f := range files {
			name := strings.TrimSuffix(filepath.Base(f), ".txt")
			if _, ok := lists[name]; ok || otherStages(name, dnsblip) || only && name != "DNSBLIP_v4" && name != "DNSBLIP_v6" {
				continue
			}
			if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// matchLists is the Match lists of Reputation by file name, which an Alias Match group may have as its source (issue #5158). The
// Reputation page names the excluded countries' file.
func matchLists(rep map[string]string, exempt string) map[string]string {
	lists := map[string]string{}
	if exempt != "" {
		lists["pfB_Match_Exempt_v4.txt"] = exempt
	}
	for _, list := range slices.Sorted(maps.Keys(rep)) { // the lists that the groups of one feed have of it are one file
		lists["pfB_Match_Rep_"+feedName(list)+".txt"] += rep[list]
	}
	return lists
}

// removeMatchLists removes each Match list of prev, the lists the last Update wrote, that next does not hold. A file no Update of
// Core wrote, as ET IQRisk's Match list or one moved there from an earlier version, is left alone.
func (s IPSets) removeMatchLists(prev, next map[string]string) error {
	dir := filepath.Join(s.Folders["match"], "generated")
	for name := range prev {
		if _, ok := next[name]; ok {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s IPSets) writeMatchLists(lists map[string]string) error {
	dir := filepath.Join(s.Folders["match"], "generated")
	for name, text := range lists {
		if err := writeList(filepath.Join(dir, name), text); err != nil {
			return err
		}
	}
	return nil
}

// otherStages is whether name is a list or baseline another stage keeps: a continent's is the GeoIP stage's, and DNSBLIP's
// stays while the caller does not supply DNSBLIP (sub-slice 9g takes it over with IPInput.DNSBLIP).
func otherStages(name string, dnsblip bool) bool {
	return slices.Contains(continents, strings.TrimSuffix(strings.TrimSuffix(name, "_v4"), "_v6")) ||
		!dnsblip && (name == "DNSBLIP_v4" || name == "DNSBLIP_v6")
}

// pruneOriginals is today's prune of the IP feed folder (pfblockerng_apply.inc, "Remove orphaned IP original feed files",
// ADR-40): every file of a feed whose download or parsed list is there (a list put
// back after a reboot has no download, issue #5002) and whose name no list of any class holds now is removed. It keys on
// the configuration, never on whether a list exists: a configured feed may hold nothing this Update and keeps its download.
// A <name>.md5.orig is its feed's change-detect probe. Another stage's baseline is left to it, as prune() does.
func (s IPSets) pruneOriginals(final map[string]map[string]string, shared feedset.Set, dnsblip bool) error {
	for _, dir := range uniqueDirs(s.FeedDirs) {
		downloads, err := filepath.Glob(filepath.Join(dir, "*.orig"))
		if err != nil {
			return err
		}
		lists, err := filepath.Glob(filepath.Join(dir, "*.parsed.ip"))
		if err != nil {
			return err
		}
		for _, d := range append(downloads, lists...) {
			name := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(filepath.Base(d), ".orig"), ".md5"), ".parsed.ip")
			// a name that is no feed name is never joined into a glob
			if !feedset.ValidStem(name) || otherStages(name, dnsblip) ||
				slices.ContainsFunc(slices.Concat(shared.Lists, shared.Held), func(l *feedset.List) bool { return l.Stem == name }) ||
				slices.ContainsFunc(classes, func(c string) bool { _, ok := final[c][name]; return ok }) {
				continue
			}
			files, err := filepath.Glob(filepath.Join(dir, name+".*"))
			if err != nil {
				return err
			}
			for _, f := range files {
				if info, err := os.Lstat(f); err == nil && !info.IsDir() {
					if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
						return err
					}
				}
			}
		}
	}
	return nil
}

// uniqueDirs is each folder of dirs once, in a stable order.
func uniqueDirs(dirs map[string]string) []string {
	var out []string
	for _, d := range dirs {
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out
}

// networks is the networks of a body that Core publishes (apply.Network): a row it refuses is left out, with one issue for the set.
func networks(out *IPOut, id, family string, body []string) []netip.Prefix {
	kept := make([]netip.Prefix, 0, len(body))
	var refused []string
	for _, row := range body {
		if m, err := apply.Network(row, family); err == nil {
			kept = append(kept, m)
		} else {
			refused = append(refused, row)
		}
	}
	if len(refused) > 0 {
		out.Issues = append(out.Issues, apply.Issue{Resource: id, Stage: "apply", Code: "member_refused",
			Message: fmt.Sprintf("%d rows are left out, being no address or prefix Core publishes, the first %q", len(refused), refused[0])})
	}
	return kept
}

// actionOf is a group action's resource action and direction, as pfb_outpost_expected_aliases() reads it: an Alias_*
// action is alias_only without a direction.
func actionOf(action string) (string, []string) {
	verb, way, _ := strings.Cut(action, "_")
	if verb == "Alias" {
		return "alias_only", nil
	}
	return strings.ToLower(verb), map[string][]string{"Inbound": {"ingress"}, "Outbound": {"egress"}, "Both": {"egress", "ingress"}}[way]
}

// scopeOf is what the lists of the group number i block: the directions of its action's rule, or, with an Alias Deny action, what
// the administrator's own rules make of that group's alias.
func scopeOf(action string, i int) ipset.Scope {
	_, way := actionOf(action)
	if way == nil {
		return ipset.Scope{Group: strconv.Itoa(i)}
	}
	return ipset.Scope{Ingress: slices.Contains(way, "ingress"), Egress: slices.Contains(way, "egress")}
}

func (s IPSets) loadState() ipState {
	var st ipState
	if b, err := os.ReadFile(filepath.Join(s.StateDir, ipStateName)); err == nil && json.Unmarshal(b, &st) == nil {
		return st
	}
	return ipState{} // a lost or unreadable state rebuilds every set from its lists
}

func (s IPSets) saveState(st ipState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeList(filepath.Join(s.StateDir, ipStateName), string(b))
}

// writeList replaces path with text by a rename, unless it holds text already.
// cidrLimit is the CIDR limit of a family, 0 for none.
func cidrLimit(ingest map[string]any, family string) int {
	if !flag(ingest, "reservedFilter") {
		return 0
	}
	return num(ingest, map[string]string{"ipv4": "cidrLimitV4", "ipv6": "cidrLimitV6"}[family])
}

// cidrLimited is a list with a CIDR limit applied: a range wider than the limit becomes its bare address (issue #3413). The parse that
// wrote the list left out the private and reserved addresses.
func cidrLimited(text string, limit int) string {
	if limit <= 0 {
		return text
	}
	var b strings.Builder
	for _, line := range strings.SplitAfter(text, "\n") {
		addr, mask, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "/")
		if n, err := strconv.Atoi(mask); ok && err == nil && n > 0 && n < limit {
			line = addr + "\n"
		}
		b.WriteString(line)
	}
	return b.String()
}

// listGroupsFile, beside the list folders, holds the lists, as <class>/<name>, that each alias but the combined ones is published from:
// a rule's alias leads Core's event log, which reads the file (eventlog's groupsFile), to the feeds of its group (issue #5133), and a list
// to its alias (issue #5132).
const listGroupsFile = "ip_lists.groups"

// writeListGroups writes listGroupsFile. With only, for a dnsbl Update, which knows no group's lists, the other aliases stay as they are
// there; one whose list is gone names nothing.
func (s IPSets) writeListGroups(groups []ipGroup, claims []claim, only bool) error {
	path := filepath.Join(filepath.Dir(s.Folders["deny"]), listGroupsFile)
	aliases := map[string][]string{}
	for _, c := range claims {
		g := groups[c.group]
		if !c.ok || c.taken {
			continue
		}
		for _, l := range g.lists {
			list := g.class + "/" + l.name
			switch { // the name of a Custom Source does not say that it is one
			case !l.custom || l.name == l.stem:
			case l.resolved:
				list += " resolved"
			default:
				list += " typed"
			}
			aliases[c.set.Name] = append(aliases[c.set.Name], list)
		}
	}
	if only {
		text, err := readList(path)
		if err != nil {
			return err
		}
		var old map[string][]string
		if json.Unmarshal([]byte(text), &old) == nil && old != nil { // none after an upgrade
			maps.Copy(old, aliases)
			aliases = old
		}
	}
	b, err := json.Marshal(aliases)
	if err != nil {
		return err
	}
	return writeList(path, string(b))
}

// listReputationFile, beside the list folders, holds each /24 that Reputation blocks in the lists of an alias, and the entries there of the
// alias's feeds as they were read: Core's event log says by it that Reputation blocked an address (eventlog's reputationFile, issue #5134).
// There is none while Reputation is off.
const listReputationFile = "ip_lists.reputation"

type reputedNetworks struct {
	Key      string              `json:"key"` // names all that the rest was made from
	Networks []string            `json:"networks,omitempty"`
	Entries  map[string][]string `json:"entries,omitempty"`
}

// writeReputation writes listReputationFile, deny being the lists of the deny class as they are published. An alias whose lists were already
// compared as they are keeps the result. With only, for a dnsbl Update, all but DNSBLIP's alias stay as they are there. After an error there is
// no file, if it can be removed: an old one would name what Reputation no longer blocks.
func (s IPSets) writeReputation(groups []ipGroup, claims []claim, deny map[string]string, set ipset.Settings, only bool) (err error) {
	path := filepath.Join(filepath.Dir(s.Folders["deny"]), listReputationFile)
	text, _ := readList(path)
	var old map[string]reputedNetworks
	if json.Unmarshal([]byte(text), &old) != nil {
		old = nil // damaged, unreadable or none: all are compared
	}
	aliases := map[string]reputedNetworks{}
	if only {
		maps.Copy(aliases, old)
		delete(aliases, "pfB_DNSBLIP_v4")
	}
	if !set.Rep && !set.DRep && !set.PRep {
		claims = nil
	}
	for _, c := range claims {
		g := groups[c.group]
		if !c.ok || c.taken || g.class != "deny" || g.family != "ipv4" || len(g.lists) == 0 { // a dnsbl Update has no list of a group
			continue
		}
		if g.lists[0].geo { // Reputation skips a continent
			continue
		}
		var read []ipset.Feed
		var left []string
		full := set.Dup || set.Agg
		key := fmt.Sprintf("1 %t", full) // 1: how ReputationIn compares, to be raised with a change of its answers
		for _, l := range g.lists {
			read, left = append(read, ipset.Feed{Name: l.name, Text: l.text}), append(left, deny[l.name])
			key += fmt.Sprintf("\n%s %s %s", l.name, digest.Bytes([]byte(l.text)), digest.Bytes([]byte(deny[l.name])))
		}
		r := reputedNetworks{Key: digest.Bytes([]byte(key))}
		if was := old[c.set.Name]; was.Key == r.Key {
			r = was
		} else {
			r.Networks, r.Entries = ipset.ReputationIn(read, left, full)
		}
		aliases[c.set.Name] = r
	}
	if len(aliases) > 0 {
		var b []byte
		if b, err = json.Marshal(aliases); err == nil {
			err = writeList(path, string(b))
		}
		if err == nil {
			return nil
		}
	}
	if removed := os.Remove(path); err == nil && !errors.Is(removed, fs.ErrNotExist) {
		err = removed
	}
	return err
}

// ListsDigestFile, beside the list folders, holds the lists' combined digest (issue #3977): the xxh128 of each list's class,
// name and xxh128, in class and name order, that of listGroupsFile and, when there is one, that of listReputationFile. Core's
// event log (#4724) reads the lists again when it moves; it stays, and the file is not rewritten, while none of these changed.
const ListsDigestFile = "ip_lists.xxhash128"

func (s IPSets) writeListsDigest() error {
	var b strings.Builder
	for _, class := range classes {
		files, err := filepath.Glob(filepath.Join(s.Folders[class], "*.txt"))
		if err != nil {
			return err
		}
		slices.Sort(files)
		for _, f := range files {
			sum, err := digest.File(f)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "%s/%s %s\n", class, filepath.Base(f), sum)
		}
	}
	db := filepath.Dir(s.Folders["deny"])
	for _, name := range []string{listGroupsFile, listReputationFile} {
		text, err := readList(filepath.Join(db, name))
		if err != nil && name == listGroupsFile {
			return err
		}
		if text != "" || name == listGroupsFile {
			fmt.Fprintf(&b, "%s %s\n", name, digest.Bytes([]byte(text)))
		}
	}
	return writeList(filepath.Join(db, ListsDigestFile), digest.Bytes([]byte(b.String())))
}

func writeList(path, text string) error {
	if sameContent(path, []byte(text)) {
		return nil
	}
	staged, err := realOperations().stageFile(path, []byte(text))
	if err != nil {
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		os.Remove(staged)
		return err
	}
	return nil
}

// readList is a list file's text, its last line terminated; a list that does not exist is empty (a feed that parsed to
// nothing on its first run publishes no list).
func readList(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		b = append(b, '\n')
	}
	return string(b), nil
}

// exemptions are the networks that the Exempt groups of family take out of the Deny lists (issue #6162), one with its prefix length on each
// line: what is on in those groups, as it was parsed into dir, but for what the user typed: that counts as the settings have it, as an Update
// of scope dnsbl parses no IP list. A network outside the size limits, which a download can have, is skipped.
// shortcut: a typed address that left a text with domain names counts until that is parsed again, tell the two apart if users miss it
func exemptions(all map[string]map[string]any, family, dir string) (string, error) {
	lowest, _ := settings.ExemptBits(family)
	var out strings.Builder
	for _, g := range feedset.Read(all, "").Groups {
		if g.Kind != family || g.Action != "Exempt" {
			continue
		}
		for _, u := range g.Uses {
			plain := u.List.Origin == feedset.Typed && u.List.PreScript == "" && u.List.PostScript == "" // a script makes another list of the text
			if plain {
				for _, l := range customsource.Read(u.List.Text, family) {
					if l.Kind == customsource.Address {
						for _, p := range typedNetworks(l.Value, family) {
							if p.Bits() >= lowest {
								out.WriteString(p.String() + "\n")
							}
						}
					}
				}
			}
			if plain && !u.List.Names {
				continue
			}
			text, err := readList(filepath.Join(dir, u.List.Stem+".parsed.ip"))
			if err != nil {
				return "", err
			}
			for row := range strings.Lines(text) {
				if p, err := apply.Network(strings.TrimSpace(row), family); err == nil && p.Bits() >= lowest {
					out.WriteString(p.String() + "\n")
				}
			}
		}
	}
	return out.String(), nil
}

// typedNetworks are those of value, an address, a network or a range of family.
func typedNetworks(value, family string) (out []netip.Prefix) {
	each := []string{value}
	if r, err := netipx.ParseIPRange(value); err == nil {
		each = nil
		for _, p := range r.Prefixes() {
			each = append(each, p.String())
		}
	}
	for _, s := range each {
		if p, err := apply.Network(s, family); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func digestOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func lines(rows []string) string {
	if len(rows) == 0 {
		return ""
	}
	return strings.Join(rows, "\n") + "\n"
}

func short(family string) string { return "v" + strings.TrimPrefix(family, "ipv") }

func str(m map[string]any, k string) string { v, _ := m[k].(string); return v }

func flag(m map[string]any, k string) bool { v, _ := m[k].(bool); return v }

func num(m map[string]any, k string) int { v, _ := m[k].(int64); return int(v) }

// CountryLookup opens the country database at path as the lookup dMax and a feed's reputation stage take: the ISO
// code of the address "<octets>.1", as geoip.CountryCode reads it, "" when the database has none.
// The caller closes the reader after the IP sets are built.
func CountryLookup(path string) (ipset.GeoLookup, *maxminddb.Reader, error) {
	db, err := maxminddb.Open(path)
	if err != nil {
		return nil, nil, err
	}
	return func(octets string) string {
		addr, err := netip.ParseAddr(octets + ".1")
		if err != nil || !addr.Is4() {
			return ""
		}
		code, err := geoip.CountryCode(db.Lookup(addr))
		if err != nil {
			return ""
		}
		return code
	}, db, nil
}
