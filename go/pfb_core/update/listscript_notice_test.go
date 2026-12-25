package update

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

// Owner decision: an Update that refuses a group's stored list script tells the user once, with a notice and a notification
// that name the group and the script; the apply files them from this issue. WHEN several feeds of one group, of each kind,
// name refused scripts THEN the Update's request holds one list_script_refused issue per kind, group, slot and script, with
// the group and script in its message; WHEN a group's script is accepted THEN it raises none. A feed the Update does not run
// (Stopped) is still named: its script would not run either.
func TestARefusedListScriptRaisesOneIssuePerGroupAndScriptPerUpdate(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip_pre_ok.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stage := &feedstage.Stage{Paths: feedstage.Paths{ScriptDirs: []string{dir}}}
	feed := func(kind, name, group, pre, post string) worklist.Item {
		return worklist.Item{Stopped: "not_run_here", Feed: feedstage.Feed{ID: kind + ":" + name, Kind: kind, Name: name,
			Group: group, PreScript: pre, PostScript: post}}
	}
	u := &updater{stages: map[string]*feedstage.Stage{"ipv4": stage, "ipv6": stage, "dnsbl": stage}, plan: worklist.Plan{Items: []worklist.Item{
		feed("ipv4", "A_v4", "G", "pfblockerng.sh", ""),
		feed("ipv4", "B_v4", "G", "pfblockerng.sh", ""),
		feed("ipv4", "C_v4", "H", "ip_pre_ok.sh", ""),
		feed("dnsbl", "D", "DNSBL_G", "", "ip_post_x.sh"),
		feed("dnsbl", "E", "DNSBL_G", "", "ip_post_x.sh"),
		feed("ipv4", "F_v4", "I", "ip_pre_pfB_Gone.star", ""),
	}}}
	if err := u.runFeeds("ipv4", "ipv6", "dnsbl"); err != nil {
		t.Fatal(err)
	}
	want := []apply.Issue{
		{Resource: "feed/ipv4:A_v4", Stage: "script", Code: "list_script_refused",
			Message: "[ G ] pre-script 'pfblockerng.sh' is not a list script of this group type and slot, or its file no longer exists; the lists of the feeds that use it are not updated and their last ones stay"},
		{Resource: "feed/dnsbl:D", Stage: "script", Code: "list_script_refused",
			Message: "[ DNSBL_G ] post-script 'ip_post_x.sh' is not a list script of this group type and slot, or its file no longer exists; it was skipped"},
		{Resource: "feed/ipv4:F_v4", Stage: "script", Code: "list_script_refused",
			Message: "[ I ] pre-script 'ip_pre_pfB_Gone.star' is not a list script of this group type and slot, or its file no longer exists; the lists of the feeds that use it are not updated and their last ones stay"},
	}
	if !reflect.DeepEqual(u.issues, want) {
		t.Fatalf("issues\n got  %+v\n want %+v", u.issues, want)
	}
}

// WHEN a refused script's feed belongs to a group's set THEN the issue names the set (ip-set/<group>/<family>), as every
// other issue of that feed does; WHEN two groups' names and scripts read the same once joined with "|" THEN each is named.
func TestARefusedListScriptNamesItsGroupsSetAndEachGroupOnce(t *testing.T) {
	stage := &feedstage.Stage{Paths: feedstage.Paths{ScriptDirs: []string{t.TempDir()}}}
	item := func(kind, name, group, pre, post string) worklist.Item {
		return worklist.Item{Stopped: "not_run_here", Feed: feedstage.Feed{ID: kind + ":" + name, Kind: kind, Name: name,
			Group: group, PreScript: pre, PostScript: post}}
	}
	u := &updater{stages: map[string]*feedstage.Stage{"ipv4": stage, "ipv6": stage},
		snap: map[string]map[string]any{"feeds/ipv6": {"groups": []any{map[string]any{"name": "G6",
			"feeds": []any{map[string]any{"header": "F"}}}}}},
		plan: worklist.Plan{Items: []worklist.Item{
			item("ipv6", "F_v6", "G6", "pfblockerng.sh", ""),
			item("ipv4", "X_v4", "A", "B|post|C", ""),
			item("ipv4", "Y_v4", "A|pre|B", "", "C"),
		}}}
	if err := u.runFeeds("ipv4", "ipv6"); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, issue := range u.issues {
		got = append(got, issue.Resource)
	}
	if want := []string{"ip-set/G6/ipv6", "feed/ipv4:X_v4", "feed/ipv4:Y_v4"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resources %q, want %q", got, want)
	}
}
