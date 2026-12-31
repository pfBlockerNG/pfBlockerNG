package update

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// Owner decision: an Update that refuses a list's script tells the user, with a notice and a notification that name the feed and the script;
// the apply files them from this issue. WHEN feeds of each kind name refused scripts THEN each list, slot and script has one
// list_script_refused issue, of the set of the feed's first group when it has one, and one failure; WHEN a feed's script is accepted THEN it
// has none.
func TestARefusedListScriptRaisesOneIssuePerFeedAndScript(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip_pre_ok.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	list := func(kind, name, pre, post string) *feedset.List {
		return &feedset.List{Kind: kind, Stem: name, Name: name, PreScript: pre, PostScript: post}
	}
	lists := []*feedset.List{list("ipv4", "A", "pfblockerng.sh", ""), list("ipv6", "B", "pfblockerng.sh", ""), list("ipv4", "C", "ip_pre_ok.sh", ""),
		list("dnsbl", "D", "", "ip_post_x.sh"), list("ipv4", "F", "ip_pre_pfB_Gone.star", "ip_post_gone.sh")}
	u := &updater{shared: sharedLists{stage: &feedrun.Stage{ScriptDirs: []string{dir}}, set: feedset.Set{Lists: lists, Groups: []feedset.Group{
		{Kind: "ipv6", Name: "G6", Uses: []feedset.Use{{List: lists[1]}}}, {Kind: "ipv6", Name: "H6", Uses: []feedset.Use{{List: lists[1]}}},
		{Kind: "dnsbl", Name: "G", Uses: []feedset.Use{{List: lists[3]}}}}}}}
	for _, l := range lists {
		u.refusedListScripts(l)
	}
	const refused = " is not a list script of this group type and slot, or its file no longer exists; "
	issue := func(resource, message string) apply.Issue {
		return apply.Issue{Resource: resource, Stage: "script", Code: "list_script_refused", Message: message}
	}
	want := []apply.Issue{
		issue("feed/ipv4:A", "[ A_v4 ] pre-script 'pfblockerng.sh'"+refused+"the list is not updated and its last one stays"),
		issue("ip-set/G6/ipv6", "[ B_v6 ] pre-script 'pfblockerng.sh'"+refused+"the list is not updated and its last one stays"),
		issue("feed/dnsbl:D", "[ D ] post-script 'ip_post_x.sh'"+refused+"it was skipped"),
		issue("feed/ipv4:F", "[ F_v4 ] pre-script 'ip_pre_pfB_Gone.star'"+refused+"the list is not updated and its last one stays"),
		issue("feed/ipv4:F", "[ F_v4 ] post-script 'ip_post_gone.sh'"+refused+"it was skipped"),
	}
	if !reflect.DeepEqual(u.issues, want) {
		t.Fatalf("issues\n got  %+v\n want %+v", u.issues, want)
	}
	for work, n := range map[string]int{"scripts/ipv4:A": 1, "scripts/ipv6:B": 1, "scripts/ipv4:C": 0, "scripts/dnsbl:D": 1, "scripts/ipv4:F": 2} {
		if found, ok := u.works[work]; !ok || len(found) != n {
			t.Errorf("%s: %+v (done: %t), want %d failures", work, found, ok, n)
		}
	}
}
