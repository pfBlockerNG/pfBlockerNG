package dnsbl_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #4468: only an ["a",rule] row led by '#' is an earlier parse's banner or element-hiding line, skipped uncounted.
// A '#'-led domain row or schema-v1 Adblock object is no such line: ReadStaged takes it, so the store leaves it out and
// the feed reports it.
func TestReadStagedSkipsOnlyHashLedAdblockArrayRows(t *testing.T) {
	staged := `["a","##.banner"]
["a","###id"]
["a","#@#.ad"]
["a","||ok.example^"]
["d","#hash.example"]
{"kind":"abp","raw":"#object"}
`
	rows, _, invalid, err := dnsbl.ReadStaged(strings.NewReader(staged))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"||ok.example^", "#hash.example", "#object"}; !reflect.DeepEqual(rows, want) || invalid != 0 {
		t.Errorf("ReadStaged = %q, invalid %d; want %q, invalid 0", rows, invalid, want)
	}
}
