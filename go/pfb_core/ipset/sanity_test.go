package ipset

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The masterfile holds what the deny folder does (issue #5129): the closing check fails only on a real fault.

// wantMaster checks that master holds each row of the deny lists under its list's name, and nothing else.
func wantMaster(t *testing.T, what string, deny []List, master []string) {
	t.Helper()
	rows := map[string][2]int{} // how often a row is in the deny folder and in the masterfile
	count := func(row string, in int) {
		n := rows[row]
		n[in]++
		rows[row] = n
	}
	for _, l := range deny {
		for _, r := range l.Lines {
			count(l.Name+" "+r, 0)
		}
	}
	for _, r := range master {
		count(r, 1)
	}
	for _, r := range slices.Sorted(maps.Keys(rows)) {
		if n := rows[r]; n[0] != n[1] {
			t.Errorf("%s: %q: the deny folder holds it %d times, the masterfile %d times", what, r, n[0], n[1])
		}
	}
}

// WHEN an IPv6 list is suppressed with De-Duplication on THEN its masterfile rows are the rows left, spelled as they are, with
// no row for a malformed one or for a list left empty; another list's rows stay. With it off the masterfile is not touched.
func TestAnIPv6SuppressionKeepsTheMasterfileInStep(t *testing.T) {
	before := []string{"A_v4 192.0.2.1", "A_v6 2001:db8::/126", "A_v6 bogus", "BadA_v6 2001:db8:1::1"}
	for _, tc := range []struct {
		name, holes string
		dedup       bool
		want        []string
	}{
		{"a part", "2001:db8::2/127\n", true, []string{"A_v4 192.0.2.1", "A_v6 2001:db8::/127", "BadA_v6 2001:db8:1::1/128"}},
		{"all of it", "2001:db8::/64\n", true, []string{"A_v4 192.0.2.1", "BadA_v6 2001:db8:1::1/128"}},
		{"nothing, a malformed row dropped", "2001:db8:f::/64\n", true, []string{"A_v4 192.0.2.1", "A_v6 2001:db8::/126", "BadA_v6 2001:db8:1::1/128"}},
		{"De-Duplication off", "2001:db8::/64\n", false, before},
	} {
		p := ResumePipeline(PipelineConfig{Settings: Settings{Dup: tc.dedup, Supp: true}, SuppV6: &tc.holes, Feeds: []PipelineFeed{
			{Name: "BadA_v6", Alias: "BadA", Text: "2001:db8:1::1\n"}, {Name: "A_v6", Alias: "A", Text: "2001:db8::/126\nbogus\n"},
			{Name: "A_v4", Alias: "A", Text: "192.0.2.1\n"}}}, State{Master: before})
		p.Pass([]string{"BadA_v6", "A_v6", "A_v4"}, nil)
		if got := slices.Sorted(slices.Values(p.State().Master)); !slices.Equal(tc.want, got) {
			t.Errorf("%s: expected master %q, actual %q", tc.name, tc.want, got)
		}
	}
}

// Scenario: a row with blanks around it counts the same on both sides of the closing check
// GIVEN De-Duplication on, and lists whose rows start or end with a blank
// WHEN the pass runs
// THEN the closing check passes; a masterfile that lacks one of those rows, or holds one more, fails it.
func TestARowWithBlanksIsNoFaultOfTheClosingCheck(t *testing.T) {
	for family, text := range map[Family]string{V4: " 192.0.2.3 \n 192.0.2.4\n192.0.2.1\n", V6: " 2001:db8::3 \n 2001:db8::4\n2001:db8::1\n"} {
		name := "A_" + string(family)
		p := NewPipeline(PipelineConfig{Settings: Settings{Dup: true}, Feeds: []PipelineFeed{{Name: name, Alias: "A", Text: text}}})
		got, master := p.Pass([]string{name}, nil), p.State().Master
		wantMaster(t, name, got.Deny, master)
		if c := got.Closing; !c.Passed || c.MasterCat != 3 || c.Deny != 3 {
			t.Errorf("%s: closing check: expected 3 rows on both sides and a pass, actual %+v", name, *c)
		}
		deny := []Feed{{Name: name, Text: text}}
		for what, other := range map[string][]string{"a row short": master[1:], "a row more": append(slices.Clone(master), name+"  192.0.2.9"),
			"an empty row more": append(slices.Clone(master), name+" ")} {
			if c := Closing(ClosingIn{Deny: deny, Master: other, Dedup: true}).Sanity; c.Passed {
				t.Errorf("%s, %s in the masterfile: expected the check to fail, actual %+v", name, what, c)
			}
		}
	}
}

// Scenario: suppressing a list that De-Duplication emptied leaves the masterfile rows of the others
// GIVEN De-Duplication and Suppression on, BadAds_v4 before Ads_v4 with the same address, and a suppressed address neither holds
// WHEN the pass runs
// THEN the masterfile still holds BadAds_v4's row, although Ads_v4's name is a part of that row.
func TestSuppressingAnEmptyListKeepsTheMasterfileRowsOfItsNamesake(t *testing.T) {
	holes := "203.0.113.1/32\n"
	p := NewPipeline(PipelineConfig{Settings: Settings{Dup: true, Supp: true}, SuppV4: &holes, Feeds: []PipelineFeed{
		{Name: "BadAds_v4", Alias: "BadAds", Text: "192.0.2.1\n"}, {Name: "Ads_v4", Alias: "Ads", Text: "192.0.2.1\n"}}})
	got := p.Pass([]string{"BadAds_v4", "Ads_v4"}, nil)
	wantMaster(t, "after the pass", got.Deny, p.State().Master)
	if !got.Closing.Passed {
		t.Errorf("closing check: expected it to pass, actual %+v", *got.Closing)
	}
}

// randomUpdates runs up to three Updates of a random configuration, as IPSets.Build does: each resumes the state of the one
// before, and a change of the settings or of the feeds makes every feed a changed one.
func randomUpdates(seed uint64, visit func(update int, cfg PipelineConfig, out PassOut, st State)) {
	r := rand.New(rand.NewPCG(seed, 5129))
	on := func(oneIn int) bool { return r.IntN(oneIn) == 0 }
	pick := func(of ...string) string { return of[r.IntN(len(of))] }
	row4 := func() string {
		net := fmt.Sprintf("198.51.%d", 100+r.IntN(3))
		switch r.IntN(12) {
		case 0:
			return net + ".0/24"
		case 1, 2, 3:
			bits := 25 + r.IntN(7)
			return netip.MustParsePrefix(fmt.Sprintf("%s.%d/%d", net, r.IntN(16)*16, bits)).Masked().String()
		case 4:
			return pick("198.51.100.0/22", "198.51.0.0/16", "0.0.0.0/0")
		case 5:
			return pick("bogus", net+".7\r", net+".7/32", "", " ", " "+net+".7", net+".7 ", " "+net+".0/25 ")
		}
		return fmt.Sprintf("%s.%d", net, r.IntN(24))
	}
	row6 := func() string {
		switch r.IntN(8) {
		case 0:
			return pick("bogus", "2001:DB8::1", "2001:db8::1\r", "2001:db8::1/64", "::/0", "", " ", " 2001:db8::3 ", " 2001:db8::4", "2001:db8::5 ")
		case 1, 2, 3:
			return netip.MustParsePrefix(fmt.Sprintf("2001:db8::%x/%d", r.IntN(32), 120+r.IntN(9))).Masked().String()
		}
		return fmt.Sprintf("2001:db8::%x", r.IntN(32))
	}
	list := func(family Family, rows int) string {
		var b strings.Builder
		if family == V4 && rows > 6 && on(3) { // a full /24, which the per-feed stage collapses
			for i := range 256 {
				fmt.Fprintf(&b, "198.51.100.%d\n", i)
			}
		}
		for range rows {
			if family == V4 {
				b.WriteString(row4() + "\n")
			} else {
				b.WriteString(row6() + "\n")
			}
		}
		return b.String()
	}
	settings := func() Settings {
		s := Settings{Dup: !on(4), Agg: on(2), Rep: on(2), DRep: on(2), PRep: on(2), Supp: on(2), Max: r.IntN(5), DMax: r.IntN(5), PMax: r.IntN(5),
			CC: "US", CCWhite: pick("match", "block", ""), CCBlack: pick("match", "block", "")}
		if !on(5) {
			s.Geo = func(octets string) string { return map[string]string{"198.51.100": "US", "198.51.101": "DE"}[octets] }
		}
		return s
	}
	scopes := []Scope{{Ingress: true}, {Egress: true}, {Ingress: true, Egress: true}, {Group: "1"}, {Group: "2"}}
	feeds := func() []PipelineFeed {
		var out []PipelineFeed
		for _, name := range []string{"pfB_Asia", "BadAds", "Ads", "Ads2", "Ads_custom", "BadAds_custom", "DNSBLIP"} {
			for _, family := range []Family{V4, V6} {
				if on(2) {
					out = append(out, PipelineFeed{Name: name + "_" + string(family), Alias: pick("X", "Y", "Z"), Text: list(family, r.IntN(8)),
						Prepared: name == "pfB_Asia", NoSuppress: name == "pfB_Asia",
						Kind: map[string]Kind{"Ads_custom": TypedCustom, "BadAds_custom": TypedCustom, "Ads2": ResolvedCustom}[name]})
				}
			}
		}
		of := map[string]Scope{"X": scopes[r.IntN(len(scopes))], "Y": scopes[r.IntN(len(scopes))], "Z": scopes[r.IntN(len(scopes))]}
		for i := range out {
			out[i].Scope = of[out[i].Alias]
		}
		r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		return out
	}
	cfg := PipelineConfig{Settings: settings(), Feeds: feeds(), Union: true}
	if on(4) {
		cfg.Placeholder = "127.1.7.7"
	}
	var st State
	for update := range 3 {
		var changed []string
		all := update == 0 || on(3)
		if update > 0 && all {
			placeholder := cfg.Placeholder
			if cfg.Settings = settings(); on(2) {
				cfg.Feeds = feeds()
			}
			cfg.Placeholder = placeholder
		}
		if all {
			holes4, holes6 := list(V4, r.IntN(4)), list(V6, r.IntN(4))
			cfg.SuppV4, cfg.SuppV6 = &holes4, &holes6
		}
		cfg.Feeds = slices.Clone(cfg.Feeds)
		for i, f := range cfg.Feeds {
			if update > 0 && on(3) {
				family := V4
				if strings.HasSuffix(f.Name, "_v6") {
					family = V6
				}
				cfg.Feeds[i].Text = list(family, r.IntN(8))
				changed = append(changed, f.Name)
			} else if all {
				changed = append(changed, f.Name)
			}
		}
		p := ResumePipeline(cfg, st)
		out := p.Pass(changed, nil)
		st = p.State()
		visit(update, cfg, out, st)
	}
}

// WHEN random configurations (every switch, both families, several feeds and groups) are updated up to three times with
// De-Duplication on THEN the masterfile holds the rows of the deny folder after each Update, and the closing check passes.
func TestTheClosingCheckPassesOnRandomConfigurations(t *testing.T) {
	t.Parallel()
	ran := 0
	for seed := range uint64(1000) {
		randomUpdates(seed, func(update int, cfg PipelineConfig, out PassOut, st State) {
			if !cfg.Dup || out.Closing == nil {
				return
			}
			ran++
			what := fmt.Sprintf("seed %d, update %d", seed, update)
			deny := slices.Clone(out.Deny)
			for i := range deny { // the refill of an empty list is in no masterfile
				deny[i].Lines = slices.DeleteFunc(slices.Clone(deny[i].Lines), func(r string) bool { return r == cfg.Placeholder })
			}
			wantMaster(t, what, deny, st.Master)
			if !out.Closing.Passed {
				t.Errorf("%s: closing check: expected it to pass, actual %+v", what, *out.Closing)
			}
		})
		if t.Failed() {
			return // the first configuration is enough to look into
		}
	}
	if ran < 1000 {
		t.Errorf("the closing check ran %d times: the configurations do not reach it", ran)
	}
}
