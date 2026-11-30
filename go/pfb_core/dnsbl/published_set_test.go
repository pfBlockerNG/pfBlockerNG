package dnsbl_test

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// Issue #4303, slice B-b: the Update worker builds pfB-DNS's snapshot from the set Publish returns, so that set must be the
// data a client of the store assembles: the feeds kept, each with its body's rows, TOP1M's rows, SafeSearch one row per host.
func TestPublishReturnsTheSetAsAClientOfTheStoreReadsIt(t *testing.T) {
	store := resources.Open(filepath.Join(t.TempDir(), "store"))
	set := dnsbl.Set{BuiltinLogFlag: "1", Top1mEnabled: true, Top1m: []string{"b.example", "a.example", "b.example", "#c"},
		Whitelist: []string{"w.example"}, PSL: []byte(psl),
		Feeds: []dnsbl.Feed{
			{Name: "One", Group: "G1", LogFlag: "1", Rows: []string{"z.example", "y.example", "z.example", "bad\x01row"}},
			{Name: "bad-name", Group: "G1", Rows: []string{"x.example"}},
			{Name: "Two", Group: "G2", Provenance: "user", Mode: "permit", Rows: []string{"q.example"}},
			{Name: "One", Group: "G3", Top1m: true, Rows: []string{"a.example"}},
		},
		SafeSearch: []dnsbl.SafeSearch{{Host: "s.example", A: "192.0.2.1", AAAA: "2001:db8::1"},
			{Host: "s.example", A: "192.0.2.2", AAAA: "2001:db8::2"}, {Host: "t.example", A: "192.0.2.3", AAAA: "2001:db8::3"}},
	}
	res, err := dnsbl.Publish(store, set)
	if err != nil {
		t.Fatal(err)
	}
	got := res.Set

	var names []string
	for _, f := range got.Feeds {
		names = append(names, f.Name+"/"+f.Group)
		if want := body(t, store, dnsbl.FeedPrefix+f.Name); !slices.Equal(f.Rows, want) {
			t.Errorf("feed %s/%s rows = %q, want its published body %q", f.Name, f.Group, f.Rows, want)
		}
	}
	if want := []string{"One/G1", "Two/G2", "One/G3"}; !slices.Equal(names, want) {
		t.Errorf("feeds = %q, want the feeds kept in order %q", names, want)
	}
	if want := body(t, store, dnsbl.Top1mID); !slices.Equal(got.Top1m, want) {
		t.Errorf("Top1m = %q, want the published body %q", got.Top1m, want)
	}
	var hosts []string
	for _, row := range got.SafeSearch {
		hosts = append(hosts, row.Host+"="+row.A)
	}
	slices.Sort(hosts)
	if want := []string{"s.example=192.0.2.2", "t.example=192.0.2.3"}; !slices.Equal(hosts, want) {
		t.Errorf("SafeSearch = %q, want one row per host, the last %q", hosts, want)
	}
	for _, row := range body(t, store, dnsbl.SafeSearchID) {
		if !strings.Contains(row, `"s.example"`) && !strings.Contains(row, `"t.example"`) {
			t.Errorf("unexpected SafeSearch body row %q", row)
		}
	}
	if got.BuiltinLogFlag != set.BuiltinLogFlag || !reflect.DeepEqual(got.Whitelist, set.Whitelist) || string(got.PSL) != psl ||
		!got.Top1mEnabled {
		t.Errorf("the set's other fields changed: %+v", got)
	}
}
