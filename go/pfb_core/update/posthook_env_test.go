package update

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The post hook's PFB_CHANGED_DNSBL_GROUPS names each changed group as the hooks always saw it, DNSBL_<group> (the former PHP
// pass appended the group's DNSBL_<group> alias; the hook page's help says "DNSBL_* groups"). The apply request keeps the
// settings' names (dnsblset.go): only the hook's spelling is the alias.
func TestThePostHookNamesTheChangedDNSBLGroupsAsDNSBLAliases(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	c := &Command{Path: fx.applyDir + "/apply.sh", Loop: fx.loop()}
	if _, err := c.Run(context.Background(), manual(), fx.log); err != nil {
		t.Fatalf("Run = %v, want success", err)
	}
	post, ok := readHook(t, fx, "post")
	if !ok {
		t.Fatal("the post hook did not run")
	}
	if groups := strings.Fields(post.Env["PFB_CHANGED_DNSBL_GROUPS"]); !slices.Equal(groups, []string{"DNSBL_Ads"}) {
		t.Errorf("PFB_CHANGED_DNSBL_GROUPS = %q, want [DNSBL_Ads]", groups)
	}
	dnsbl, _ := fx.request(t)["dnsbl"].(map[string]any)
	groups, _ := dnsbl["groups"].([]any)
	if len(groups) != 1 || groups[0].(map[string]any)["name"] != "Ads" {
		t.Errorf("the apply request's dnsbl groups = %v, want the settings' name Ads", groups)
	}
}

// PFB_DNSBL_CHANGED is 1 when the Core Updater published a changed DNSBL build, even when the apply reports no DNSBL change
// of its own: pfB-DNS takes the build from Core, not from the apply.
func TestThePostHookSaysDNSBLChangedWhenCorePublishedAChangedBuild(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	touch(t, fx.applyDir+"/dnsbl-unchanged", "")
	c := &Command{Path: fx.applyDir + "/apply.sh", Loop: fx.loop()}
	if _, err := c.Run(context.Background(), manual(), fx.log); err != nil {
		t.Fatalf("Run = %v, want success", err)
	}
	post, ok := readHook(t, fx, "post")
	if !ok {
		t.Fatal("the post hook did not run")
	}
	if got := post.Env["PFB_DNSBL_CHANGED"]; got != "1" {
		t.Errorf("PFB_DNSBL_CHANGED = %q, want 1: the Update published a changed DNSBL build", got)
	}
}
