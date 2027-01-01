package dnsbl_test

// The SafeSearch corpus of sub-slice 9g (issue #4038): tests/core/fixtures/dnsbl_safesearch_parity.json, frozen against
// the retired PHP SafeSearch stage. Each case's lists are written to a folder and read
// by SafeSearchTable, which resolves nothing: the fixture resolver is today's PHP's alone (owner, 2026-11-23: pfB-DNS
// asks for a CNAME row's target). Its rows are written as the decider's CSV, as pfb_ss_csv_rows() writes them,
// and compared with expect.csv, the hosts it leaves out with expect.refused.

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

type safeSearchCase struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Policy      struct {
		SafeSearch        bool     `json:"safeSearch"`
		SafeSearchYoutube string   `json:"safeSearchYoutube"`
		SafeSearchDoh     bool     `json:"safeSearchDoh"`
		SafeSearchDohList []string `json:"safeSearchDohList"`
	} `json:"policy"`
	Files    map[string]string    `json:"files"`
	Resolver map[string][2]string `json:"resolver"`
	Expect   struct {
		CSV     string   `json:"csv"`
		Refused []string `json:"refused"`
	} `json:"expect"`
	OldExpect *struct {
		CSV string `json:"csv"`
	} `json:"old_expect"`
}

// csvOf writes rows as the decider's SafeSearch CSV (pfb_ss_csv_rows()): a CNAME row ends with the two address
// columns PHP wrote, empty.
func csvOf(rows []dnsbl.SafeSearch) string {
	var b strings.Builder
	for _, r := range rows {
		if r.A == "cname" {
			b.WriteString(strings.Join([]string{r.Host, r.A, r.AAAA, "", ""}, ",") + "\n")
		} else {
			b.WriteString(strings.Join([]string{r.Host, r.A, r.AAAA}, ",") + "\n")
		}
	}
	return b.String()
}

// Each row says which of the package's lists it is from: a Group Policy turns them off one by one (issue #1617).
func TestSafeSearchTableNamesTheList(t *testing.T) {
	dir := t.TempDir()
	for list, host := range map[string]string{"safesearch": "search.example", "youtube_restrict": "strict.example", "youtube_restrictmoderate": "moderate.example"} {
		if err := os.WriteFile(filepath.Join(dir, "pfb_dnsbl."+list+".conf"), []byte(`local-data: "`+host+` A 192.0.2.1"`+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "pfb_dnsbl.doh.conf"), []byte(`local-zone: "doh.example" always_nxdomain`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for youtube, host := range map[string]string{"Strict": "strict.example", "Moderate": "moderate.example"} {
		rows, _ := dnsbl.SafeSearchTable(dir, dnsbl.SafeSearchPolicy{Enable: true, YouTube: youtube, DoH: true, DoHList: []string{"doh.example"}})
		got := map[string]string{}
		for _, row := range rows {
			got[row.Host] = row.List
		}
		want := map[string]string{"search.example": "safesearch", "www.search.example": "safesearch", host: "youtube", "www." + host: "youtube", "doh.example": "doh"}
		if !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", youtube, got, want)
		}
	}
}

// #6817: "=<name>" is the server of that name alone and "*" is every server; any other text selects the lines that hold it, as pfSense's stored values need.
func TestTheDoHListTakesExactNamesAndAll(t *testing.T) {
	dir := t.TempDir()
	var conf strings.Builder
	all := []string{"dns.example", "family.dns.example", "dns.example.net", "other.example"}
	for _, host := range all {
		conf.WriteString(`local-zone: "` + host + `" always_nxdomain` + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "pfb_dnsbl.doh.conf"), []byte(conf.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ list, want []string }{
		"an exact name":             {[]string{"=dns.example"}, all[:1]},
		"two":                       {[]string{"=family.dns.example", "=other.example"}, []string{all[1], all[3]}},
		"no server of Core's":       {[]string{"=example"}, nil},
		"no name":                   {[]string{"="}, nil},
		"all":                       {[]string{"*"}, all},
		"a stored value of pfSense": {[]string{"dns.example"}, all[:3]},
		"both kinds":                {[]string{"=dns.example", "other"}, []string{all[0], all[3]}},
	} {
		t.Run(name, func(t *testing.T) {
			rows, _ := dnsbl.SafeSearchTable(dir, dnsbl.SafeSearchPolicy{DoH: true, DoHList: tc.list})
			var got []string
			for _, row := range rows {
				got = append(got, row.Host)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("%q blocks %q, want %q", tc.list, got, tc.want)
			}
		})
	}
}

// #6817: doh_servers.txt, which a platform reads for its choice of servers, names every server that "*" blocks, one on each line, and no other. A name that
// it gives is what "=<name>" takes: lower case, without a final dot.
func TestTheDoHServersFileNamesEveryServerOfTheList(t *testing.T) {
	share := filepath.Join("..", "..", "..", "src", "usr", "local", "pkg", "pfblockerng", "core", "share")
	text, err := os.ReadFile(filepath.Join(share, "doh_servers.txt"))
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	rows, _ := dnsbl.SafeSearchTable(share, dnsbl.SafeSearchPolicy{DoH: true, DoHList: []string{"*"}})
	var servers []string
	for _, row := range rows {
		servers = append(servers, row.Host)
	}
	if !slices.Equal(names, servers) {
		t.Errorf("the file names %d servers, Core blocks %d; in the same order they are\n%q\n%q", len(names), len(servers), names, servers)
	}
	for _, name := range names {
		rows, _ := dnsbl.SafeSearchTable(share, dnsbl.SafeSearchPolicy{DoH: true, DoHList: []string{"=" + name}})
		if len(rows) != 1 || rows[0].Host != name || name != strings.ToLower(name) || strings.HasSuffix(name, ".") {
			t.Errorf("%q selects %+v, want that server alone", name, rows)
		}
	}
}

func TestSafeSearchTableMatchesTheParityFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "dnsbl_safesearch_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema      int              `json:"schema"`
		Description string           `json:"description"`
		Cases       []safeSearchCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || doc.Schema != 1 || len(doc.Cases) < 10 {
		t.Fatalf("fixture: err %v, schema %d, %d cases", err, doc.Schema, len(doc.Cases))
	}
	shipped := filepath.Join("..", "..", "..", "src", "usr", "local", "pkg", "pfblockerng", "core", "share")
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			if c.OldExpect != nil && c.OldExpect.CSV == c.Expect.CSV {
				t.Fatal("old_expect equals expect: not a departure")
			}
			dir := t.TempDir()
			for name, text := range c.Files {
				if text == "shipped" {
					b, err := os.ReadFile(filepath.Join(shipped, "pfb_dnsbl."+name+".conf"))
					if err != nil {
						t.Fatal(err)
					}
					text = string(b)
				}
				if err := os.WriteFile(filepath.Join(dir, "pfb_dnsbl."+name+".conf"), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			p := dnsbl.SafeSearchPolicy{Enable: c.Policy.SafeSearch, YouTube: c.Policy.SafeSearchYoutube, DoH: c.Policy.SafeSearchDoh,
				DoHList: c.Policy.SafeSearchDohList}
			rows, refused := dnsbl.SafeSearchTable(dir, p)
			if got := csvOf(rows); got != c.Expect.CSV {
				t.Errorf("SafeSearch CSV\n got %q\nwant %q", got, c.Expect.CSV)
			}
			if !slices.Equal(refused, c.Expect.Refused) && (len(refused) > 0 || len(c.Expect.Refused) > 0) {
				t.Errorf("refused = %q, want %q", refused, c.Expect.Refused)
			}
			if c.Expect.CSV == "" && rows != nil {
				t.Errorf("rows = %v, want nil: no host publishes no SafeSearch body", rows)
			}
		})
	}
}
