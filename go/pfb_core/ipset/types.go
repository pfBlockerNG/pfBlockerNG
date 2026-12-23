package ipset

// Family is the address family of a list; a feed or logical-set name carries it as the suffix "_v4" or "_v6".
type Family string

const (
	V4 Family = "v4"
	V6 Family = "v6"
)

// Feed is one named member list as the raw text of its file. CRLF, a missing final newline, blank lines and order are
// significant. Scope is what the list blocks. Covered, which only PMax reads, is a Custom List's rows that an earlier list covers
// (RecomputeOut.Covered).
type Feed struct {
	Name, Text string
	Scope      Scope
	Kind       Kind
	Covered    []string
}

// Kind tells a group's Custom List from every other list. De-Duplication takes no row of a Custom List (issue #5552). The kinds are in
// the order in which they get the /24 that dMax or pMax puts in the place of rows: a Custom List keeps its rows beside a list of an
// earlier kind that gets it and covers its scope (issue #5316), so that no typed address rests on a list that Suppression opens.
// Suppression takes no typed address (issue #5746).
type Kind int

const (
	FeedList       Kind = iota // a feed, a continent or DNSBLIP
	ResolvedCustom             // a Custom List with Enable Domain/AS: what its domains and AS numbers resolve to
	TypedCustom                // a Custom List of addresses the user typed
)

// Scope is what a deny list blocks, which decides the lists it stands in for: connections that come in, that go out, or both.
// Group is set for a list whose use Core does not know (an Alias Deny group's, for the administrator's own rules): it stands in
// for the lists of its group alone, and they for it. Set beside directions, for a group whose table did not load (issue #5214), the
// list still stands in for its group alone, but a list without a Group stands in for it, by the directions. Lists with the same scope,
// the zero one too, stand in for each other.
type Scope struct {
	Ingress, Egress bool
	Group           string
}

// covers reports whether a list of scope s blocks at least what one of scope o does.
func (s Scope) covers(o Scope) bool {
	return (s.Group == o.Group || s.Group == "" && (o.Ingress || o.Egress)) && (s.Ingress || !o.Ingress) && (s.Egress || !o.Egress)
}

// List is one named member list as the lines of its file: the text split at "\n", a final unterminated line counted, "\r"
// kept in its line.
type List struct {
	Name  string
	Lines []string
}

// GeoLookup maps the first three octets of an IPv4 address ("203.0.113") to an ISO country code, "" for an unknown address.
// A nil GeoLookup means there is no GeoIP tool at all.
type GeoLookup func(octets string) string

// RepMode is the reputation stage of a recompute pass; only v4 passes honour it.
type RepMode string

const (
	RepOff  RepMode = "off"
	RepDMax RepMode = "dmax"
	RepPMax RepMode = "pmax"
)

// Reputation is the dMax and pMax setting. Max is the member count per /24 that a /24 must exceed to be an offender; below 1 it is unset and no /24 is one. The rest
// is dMax only: CC is a comma separated country list (no spaces) matched entry by entry, CCWhite and CCBlack are "match",
// "block" or any other value, and Geo classifies each offender /24.
type Reputation struct {
	Max              int
	CC               string
	CCWhite, CCBlack string
	Geo              GeoLookup
}
