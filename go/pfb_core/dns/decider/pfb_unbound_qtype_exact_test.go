// DS and DNSKEY of a name only exact-match entries list go to Unbound, unlogged: the names below it are not listed, and a
// client that validates them needs both. Anything else that matches the name keeps both blocked (issue #4606).
package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// qtServe puts the lists of feeds, built and read back through the snapshot file, under set's settings in a module whose
// dnsbl.log is in dir; extra then edits the snapshot.
func qtServe(t *testing.T, dir string, feeds []dnsbl.Feed, set func(*pfbSettings), extra func(*snapshot)) (*pfbUnbound, *Frontend) {
	t.Helper()
	m, f := moduleWithLogs(t, dir)
	opInstall(t, m, func(s *pfbSettings) {
		opEnable(s)
		if set != nil {
			set(s)
		}
	}, func(s *snapshot) {
		lists := smallSet()
		lists.Feeds, lists.TLDWildcard, lists.TLDExclusions = feeds, true, []string{"excluded.example.com", "xn--bnk-1ce.com"}
		built, err := snapshotFromSet(lists, s.settings, nil)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
		if err := writeSnapshotFile(path, built); err != nil {
			t.Fatal(err)
		}
		loaded, err := loadSnapshotFile(path)
		if err != nil {
			t.Fatal(err)
		}
		loaded.settings, loaded.gen = s.settings, s.gen
		*s = *loaded
		if extra != nil {
			extra(s)
		}
	})
	return m, f
}

var qtTypeText = map[uint16]string{RR_TYPE_A: "A", RR_TYPE_AAAA: "AAAA", 43: "DS", 48: "DNSKEY", 257: "TYPE257"}

// Scenario: a listed name is asked for DS and DNSKEY among other types, in several orders.
// Given the lists of each case, when a LAN client asks for the types in order, then DS and DNSKEY reach Unbound, unlogged,
// exactly when only exact-match entries match the name; every other query is answered by the module and logged with its own
// type, whatever was asked before it.
func TestResolveLeavesDSAndDNSKEYOfAnExactEntryToUnbound(t *testing.T) {
	const exactRegex = `/^ads\.example\.com$/`
	feed := func(name string, rows ...string) dnsbl.Feed {
		return dnsbl.Feed{Name: name, Group: "DNSBL_G", LogFlag: "1", Rows: rows}
	}
	custom := func(rows ...string) dnsbl.Feed {
		f := feed("G_custom", rows...)
		f.Provenance = "user"
		return f
	}
	nxdomain := feed("F", "ads.example.com")
	nxdomain.LogFlag = "3"
	for _, tc := range []struct {
		name     string
		feeds    []dnsbl.Feed
		set      func(*pfbSettings)
		extra    func(*snapshot)
		qname    string
		upstream bool
	}{
		{"an exact entry", []dnsbl.Feed{feed("F", "ads.example.com")}, nil, nil, "", true},
		{"an exact entry in NXDOMAIN mode", []dnsbl.Feed{nxdomain}, nil, nil, "", true},
		{"an exact entry and a rule for the names below it alone", []dnsbl.Feed{feed("F", "ads.example.com", ".ads.example.com^")}, nil, nil, "", true},
		{"an exact entry and an allow for its zone", []dnsbl.Feed{custom("ads.example.com"), feed("F", "@@||example.com^")}, nil, nil, "", true},

		{"a zone entry of the name", []dnsbl.Feed{feed("F", "ads.example.com"), feed("G", "||ads.example.com^")}, nil, nil, "", false},
		{"a zone entry above the name", []dnsbl.Feed{feed("F", "ads.example.com"), feed("G", "||example.com^")}, nil, nil, "", false},
		{"a zone entry an allow overrides", []dnsbl.Feed{custom("ads.example.com"), feed("F", "||example.com^"), feed("G", "@@||example.com^")}, nil, nil, "", false},
		{"a feed regex", []dnsbl.Feed{feed("F", "ads.example.com", `/^ads[.]/`)}, nil, nil, "", false},
		{"a regex alone", []dnsbl.Feed{feed("F", `/^ads[.]/`)}, nil, nil, "", false},
		{"a user regex", []dnsbl.Feed{feed("F", "ads.example.com")}, nil, func(s *snapshot) {
			s.userRegexDB.set("r", &regexEntry{re: regexp.MustCompile(`^ads\.`), band: 5})
		}, "", false},
		// The build folds these regexes into exact entries.
		{"a feed regex for the exact name", []dnsbl.Feed{feed("F", exactRegex)}, nil, nil, "", false},
		{"a Custom_List regex for the exact name", []dnsbl.Feed{custom(exactRegex)}, nil, nil, "", false},
		{"an exact entry and a regex for the exact name", []dnsbl.Feed{feed("F", "ads.example.com", exactRegex)}, nil, nil, "", false},
		{"a regex for the exact name, then an exact entry", []dnsbl.Feed{feed("F", exactRegex), feed("G", "ads.example.com")}, nil, nil, "", false},
		{"a regex for the exact name, then a TLD Exclusion's zone rule", []dnsbl.Feed{feed("F", `/^excluded\.example\.com$/`, "||excluded.example.com^")}, nil, nil, "excluded.example.com", false},
		{"a TLD Exclusion's zone rule", []dnsbl.Feed{feed("F", "||excluded.example.com^")}, nil, nil, "excluded.example.com", true},
		{"a TLD the TLD Allow list lacks", []dnsbl.Feed{feed("F", "ads.example.com")}, func(s *pfbSettings) {
			s.tldAllow, s.tldAllowList = true, []string{"example"}
		}, nil, "", false},
		{"IDN blocking", []dnsbl.Feed{feed("F", "xn--bnk-1ce.com")}, func(s *pfbSettings) { s.idnMode = IdnModeAll }, nil, "xn--bnk-1ce.com", false},
		{"IDN Confusable blocking", []dnsbl.Feed{feed("F", "xn--bnk-1ce.com")}, func(s *pfbSettings) {
			s.idnMode, s.pythonIdnEscalateSuspicious = IdnModeConfusable, true
		}, nil, "xn--bnk-1ce.com", false},
	} {
		if tc.qname == "" {
			tc.qname = "ads.example.com"
		}
		for _, order := range [][]uint16{{43, 48, RR_TYPE_A, 257}, {RR_TYPE_A, 48, 43, 257}, {257, 43, RR_TYPE_AAAA, 48}} {
			t.Run(fmt.Sprintf("%s %v", tc.name, order), func(t *testing.T) {
				dir := t.TempDir()
				m, f := qtServe(t, dir, tc.feeds, tc.set, tc.extra)
				unbound := &recorder{answer: qtSOAReply(t)}
				var wantAsked, wantLogged, asked, logged []string
				for _, qtype := range order {
					if f.Resolve(qtypeWire(t, tc.qname+".", qtype), "192.0.2.10", unbound.forward, "UDP", "", "") == nil {
						t.Errorf("%s: no reply", qtTypeText[qtype])
					}
					if tc.upstream && (qtype == 43 || qtype == 48) {
						wantAsked = append(wantAsked, qtTypeText[qtype])
					} else {
						wantLogged = append(wantLogged, qtTypeText[qtype])
					}
				}
				for _, wire := range unbound.wires {
					asked = append(asked, qtTypeText[parse(t, wire).Questions[0].Qtype])
				}
				for _, row := range qtLogRows(t, m, dir) {
					logged = append(logged, row[10])
				}
				if !slices.Equal(asked, wantAsked) || !slices.Equal(logged, wantLogged) {
					t.Errorf("(asked of Unbound, dnsbl.log types) = (%q, %q), want (%q, %q)", asked, logged, wantAsked, wantLogged)
				}
			})
		}
	}
}

// Scenario: a validating client looks up a name below an exact-match entry.
// Given ads.example.com listed as an exact entry and CNAME validation on, when the client asks for the DS and DNSKEY of it
// and of the unlisted www.ads.example.com, then it gets Unbound's answer to each, also one that carries a CNAME to a listed
// name for the listed one.
func TestResolveRelaysUnboundsDSAndDNSKEYAnswerForAnExactEntry(t *testing.T) {
	dir := t.TempDir()
	feeds := []dnsbl.Feed{{Name: "F", Group: "DNSBL_G", LogFlag: "1", Rows: []string{"ads.example.com", "||listed.example^"}}}
	m, f := qtServe(t, dir, feeds, func(s *pfbSettings) { s.pythonCname = true }, nil)
	for _, qtype := range []uint16{43, 48} {
		for _, name := range []string{"www.ads.example.com.", "ads.example.com."} {
			// No code here reads the record's RDATA.
			rrs := []dnswire.RR{{Name: name, Rtype: qtype, Rclass: 1, TTL: 300, Rdata: []byte{1, 1, 3, 13, 7}}}
			if name == "ads.example.com." {
				rrs[0].Name = "a.listed.example."
				rrs = append([]dnswire.RR{opRR(t, name+" 300 IN CNAME a.listed.example.")}, rrs...)
			}
			unbound := &recorder{answer: func(wire []byte) []byte { return replyTo(t, wire, 0, rrs...) }}
			reply := f.Resolve(qtypeWire(t, name, qtype), "192.0.2.10", unbound.forward, "UDP", "", "")
			if reply == nil || !sameRRs(parse(t, reply).Answers, rrs) {
				t.Errorf("%s %s: reply %x, want Unbound's answer %+v", name, qtTypeText[qtype], reply, rrs)
			}
		}
	}
	if rows := qtLogRows(t, m, dir); len(rows) != 0 {
		t.Errorf("dnsbl.log = %q, want no row", rows)
	}
}
