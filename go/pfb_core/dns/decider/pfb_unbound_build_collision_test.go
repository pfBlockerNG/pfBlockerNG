package decider

import (
	"fmt"
	"iter"
	"slices"
	"strconv"
	"testing"
)

// issue #4294: when rows collide on a name, the higher band wins and, within a band, the row the manifest lists first.
// The winner decides the reply (its logFlag) and the group the block is logged under. The manifest lists the groups in
// this order: the Primary groups, the category feeds, then the other groups as on the DNSBL page.

const colHost = "webhop.net"

type colShape struct {
	line       string
	coversHost bool
	band       int // of a feed's row
}

var colShapes = []colShape{
	{colHost, true, 1},
	{"||" + colHost + "^", true, 1},
	{"." + colHost + "^", false, 1},
	{"||" + colHost + "^$important", true, 3},
	{"." + colHost + "^$important", false, 3},
}

type colRow struct {
	colShape
	user, filtered bool // a Custom Source row; a TOP1M-filtered group
}

// colEachRows calls do with every list of 1 to 3 rows.
func colEachRows(do func(rows []colRow)) {
	var all []colRow
	for _, shape := range colShapes {
		for flags := range 4 {
			all = append(all, colRow{shape, flags&1 != 0, flags&2 != 0})
		}
	}
	var extend func(rows []colRow)
	extend = func(rows []colRow) {
		for _, row := range all {
			next := append(slices.Clone(rows), row)
			do(next)
			if len(next) < 3 {
				extend(next)
			}
		}
	}
	extend(nil)
}

func colBuild(t *testing.T, rules pslRules, rows []colRow, exclusion ...string) *buildResult {
	t.Helper()
	var feeds []manifestFeed
	for i, row := range rows {
		feed := bldFeed(strconv.Itoa(i), fmt.Sprintf("FEED%d", i), fmt.Sprintf("GRP%d", i))
		feed.top1m = row.filtered
		if row.user {
			feed.provenance = "user"
		}
		feeds = append(feeds, feed)
	}
	config := newBuildConfig()
	config.pslRules, config.tldWildcardExclusion = rules, exclusion
	reader := func(raw string) iter.Seq2[string, error] {
		i, _ := strconv.Atoi(raw)
		return lineSeq([]string{rows[i].line})
	}
	result, err := build(buildManifest{feeds: feeds}, config, reader, true, lineSeq([]string{colHost}))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// colWant is the group that must block a name, "" for none: the host or a subdomain of it, listed in a TOP1M in use or not.
func colWant(rows []colRow, host, listed bool) string {
	best, group := 0, ""
	for i, row := range rows {
		if host && !row.coversHost || listed && row.filtered {
			continue
		}
		band := row.band
		if row.user {
			band = PRIO_USER_BLOCK
		}
		if band > best {
			best, group = band, fmt.Sprintf("GRP%d", i)
		}
	}
	return group
}

func colGroup(result *buildResult, entry *blockEntry) string {
	if entry == nil {
		return ""
	}
	return result.feedGroupIndexDB[entry.index].group
}

func TestTheFirstRowOfTheHighestBandBlocksAWildcardName(t *testing.T) {
	rules := bldRules(t, bldAuthority([]string{"com", "net"}))
	colEachRows(func(rows []colRow) {
		for i := range rows {
			if rows[i].user && rows[i].line == colHost {
				rows[i].line = "." + colHost // without the dot, a line of a Custom Source is no wildcard (issue #6119)
			}
		}
		result := colBuild(t, rules, rows)
		for _, name := range []struct {
			name         string
			host, listed bool
		}{{colHost, true, true}, {"www." + colHost, false, true}, {"a." + colHost, false, false}} {
			for _, top1mOff := range []bool{false, true} {
				_, entry := findZoneMatch(name.name, result.zoneDB, top1mOff)
				if got, want := colGroup(result, entry), colWant(rows, name.host, name.listed && !top1mOff); got != want {
					t.Fatalf("%s (TOP1M off %t) is blocked by %q, want %q: %+v", name.name, top1mOff, got, want, rows)
				}
			}
		}
	})
}

func TestTheFirstRowOfTheHighestBandBlocksAnExactName(t *testing.T) {
	// A TLD Exclusion host is blocked by exact entries only, so a '.host^' mask blocks nothing.
	rules := bldRules(t, bldAuthority([]string{"com", "net"}))
	colEachRows(func(rows []colRow) {
		result := colBuild(t, rules, rows, colHost)
		if len(result.zoneDB) != 0 {
			t.Fatalf("a zone for an excluded host: %+v", rows)
		}
		for _, top1mOff := range []bool{false, true} {
			cfg := evaluateConfig{top1mOff: top1mOff, top1mSpared: result.top1mSpared}
			if got, want := colGroup(result, cfg.dataEntry(colHost, result.dataDB)), colWant(rows, true, !top1mOff); got != want {
				t.Fatalf("(TOP1M off %t) blocked by %q, want %q: %+v", top1mOff, got, want, rows)
			}
		}
	})
}

// colRegexBuild builds an exact row and a regex row that folds to the same name, in the given order.
func colRegexBuild(t *testing.T, order []string, regexFiltered bool) *buildResult {
	t.Helper()
	lines := map[string]string{"exact": colHost, "regex": `/^webhop\.net$/`}
	config := newBuildConfig()
	config.tldWildcardExclusion = []string{colHost}
	var feeds []manifestFeed
	for _, name := range order {
		feed := bldFeed(name, name, name)
		feed.top1m = regexFiltered && name == "regex"
		feeds = append(feeds, feed)
	}
	reader := func(raw string) iter.Seq2[string, error] { return lineSeq([]string{lines[raw]}) }
	result, err := build(buildManifest{feeds: feeds}, config, reader, true, lineSeq([]string{colHost}))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestALosingRegexRowKeepsItsMarkOnTheWinningExactEntry(t *testing.T) {
	// Whichever row is listed first, the entry is that group's and still answers as one a regex matched.
	for _, order := range [][]string{{"exact", "regex"}, {"regex", "exact"}} {
		result := colRegexBuild(t, order, false)
		entry := result.dataDB[colHost]
		if colGroup(result, entry) != order[0] || !entry.regex {
			t.Errorf("%v: entry of %q (%+v), want %q with the regex mark", order, colGroup(result, entry), entry, order[0])
		}
	}
}

func TestALosingRegexRowKeepsItsMarkWithTOP1MOff(t *testing.T) {
	// Given a TOP1M-filtered regex row for a listed name, Then with TOP1M off the first group's entry blocks with the
	// regex mark, and with TOP1M on the exact row's blocks without it.
	for _, order := range [][]string{{"exact", "regex"}, {"regex", "exact"}} {
		result := colRegexBuild(t, order, true)
		on := evaluateConfig{top1mSpared: result.top1mSpared}.dataEntry(colHost, result.dataDB)
		off := evaluateConfig{top1mSpared: result.top1mSpared, top1mOff: true}.dataEntry(colHost, result.dataDB)
		if colGroup(result, on) != "exact" || on.regex {
			t.Errorf("%v, TOP1M on: entry of %q (%+v), want \"exact\" without the mark", order, colGroup(result, on), on)
		}
		if colGroup(result, off) != order[0] || !off.regex {
			t.Errorf("%v, TOP1M off: entry of %q (%+v), want %q with the mark", order, colGroup(result, off), off, order[0])
		}
	}
}

func TestOnlyACustomListRowReplacesAWholeTLDBlock(t *testing.T) {
	// A TLD Blacklist entry outranks a feed's row, and yields to the user's own (issue #5943). The winner names the block and picks the reply.
	config := newBuildConfig()
	config.pslRules, config.tldWildcardBlacklist = bldRules(t, bldAuthority([]string{"com", "co.uk"})), []string{"co.uk"}
	feed := bldFeed("r", "F", "G")
	feed.logFlag = "3"
	for provenance, want := range map[string][2]string{"": {"DNSBL_TLD", "0"}, "user": {"G", "3"}} {
		feed.provenance = provenance
		result := bldMustBuild(t, []manifestFeed{feed}, config, bldReader("||co.uk^"))
		if entry := result.zoneDB["co.uk"]; colGroup(result, entry) != want[0] || entry.log != want[1] {
			t.Errorf("provenance %q: co.uk is blocked by %q (%+v), want %s with flag %s", provenance, colGroup(result, entry), entry, want[0], want[1])
		}
	}
}

func TestTheFirstGroupPicksTheReply(t *testing.T) {
	// Given one domain in two groups with different blocking modes, When it is queried,
	// Then the group listed first (a Primary group is) picks the reply and is the one logged.
	for _, line := range []string{"mask.icloud.com", "||mask.icloud.com^"} {
		for _, flags := range [][2]string{{"3", "0"}, {"0", "3"}} {
			first, second := bldFeed("a", "First", "First"), bldFeed("b", "Second", "Second")
			first.logFlag, second.logFlag = flags[0], flags[1]
			result := bldMustBuild(t, []manifestFeed{first, second}, newBuildConfig(), bldReader(line))
			entry := result.dataDB["mask.icloud.com"]
			if entry == nil {
				_, entry = findZoneMatch("mask.icloud.com", result.zoneDB, false)
			}
			if colGroup(result, entry) != "First" || entry.log != flags[0] {
				t.Errorf("%s %v: blocked by %q (%+v), want First with flag %q", line, flags, colGroup(result, entry), entry, flags[0])
			}
		}
	}
}

func TestTwoRowsWhoseJoinedNamesMatchKeepTheirOwnRankAndTOP1MFilter(t *testing.T) {
	// Given two rows whose feed and group names join to one string, the first of them TOP1M-filtered,
	// Then the first still blocks a name TOP1M does not list, and the second a name it lists.
	first, second := bldFeed("a", "F", "DNSBL_XDNSBL_Y"), bldFeed("b", "FDNSBL_X", "DNSBL_Y")
	first.logFlag, second.logFlag, first.top1m = "3", "0", true
	for _, exclusion := range [][]string{nil, {colHost, "example.net"}} {
		config := newBuildConfig()
		config.pslRules, config.tldWildcardExclusion = bldRules(t, bldAuthority([]string{"com", "net"})), exclusion
		reader := func(string) iter.Seq2[string, error] { return lineSeq([]string{colHost, "example.net"}) }
		result, err := build(buildManifest{feeds: []manifestFeed{first, second}}, config, reader, true, lineSeq([]string{colHost}))
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]manifestFeed{"example.net": first, colHost: second} {
			entry := result.dataDB[name]
			if exclusion == nil {
				_, entry = findZoneMatch(name, result.zoneDB, false)
			}
			if entry == nil || colGroup(result, entry) != want.group || entry.log != want.logFlag {
				t.Errorf("exclusion %v: %s is blocked by %q (%+v), want %q with flag %q",
					exclusion, name, colGroup(result, entry), entry, want.group, want.logFlag)
			}
		}
	}
}

func TestTheTOP1MFilterHoldsForARowTheSuffixPolicyDemotesToExact(t *testing.T) {
	// Given a TOP1M-filtered row for a listed private suffix that the feed suffix policy blocks as an exact name only,
	// Then TOP1M leaves the name unblocked, and an unlisted suffix of the same row stays blocked.
	config := newBuildConfig()
	config.pslRules = bldRules(t, bldAuthority([]string{"com", "net"}, colHost, "example.net"))
	config.pslIncludePrivate, config.pslFeedPrivatePolicy = false, "apex"
	feed := bldFeed("r", "F", "G")
	feed.top1m = true
	reader := func(string) iter.Seq2[string, error] { return lineSeq([]string{colHost, "example.net"}) }
	result, err := build(buildManifest{feeds: []manifestFeed{feed}}, config, reader, true, lineSeq([]string{colHost}))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.zoneDB) != 0 || result.dataDB[colHost] != nil || result.dataDB["example.net"] == nil {
		t.Errorf("data %v, zone %v; want only example.net, as an exact entry", result.dataDB, result.zoneDB)
	}
}
