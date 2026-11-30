package dnsbl_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// Result.Set's SafeSearch is the rows the store holds: a row too long for a member is left out of both.
func TestTheResultSetLeavesOutTheSafeSearchRowsTheStoreDrops(t *testing.T) {
	store := resources.Open(filepath.Join(t.TempDir(), "store"))
	long := strings.Repeat("a", resources.MaxMemberLength) + ".example"
	res, err := dnsbl.Publish(store, dnsbl.Set{BuiltinLogFlag: "0", PSL: []byte(psl), SafeSearch: []dnsbl.SafeSearch{
		{Host: "kept.example", A: "192.0.2.1", AAAA: "::1"}, {Host: long, A: "192.0.2.2", AAAA: "::2"}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Dropped[dnsbl.SafeSearchID] != 1 {
		t.Fatalf("dropped = %v, want the long row dropped", res.Dropped)
	}
	if len(res.Set.SafeSearch) != 1 || res.Set.SafeSearch[0].Host != "kept.example" {
		t.Errorf("Result.Set.SafeSearch = %d rows, want the kept row alone", len(res.Set.SafeSearch))
	}
}
