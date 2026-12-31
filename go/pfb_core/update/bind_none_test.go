package update

import (
	"slices"
	"testing"
)

// Scenario: the interface of two feeds loses its address (issue #5937)
// GIVEN a group whose two feeds have a list
// WHEN a forced download runs with the address that binds nothing, which pfSense sends for such an interface
// THEN both downloads fail for that reason, and the group's set is as before.
func TestAFeedWhoseInterfaceHasNoAddressKeepsItsList(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.useShared(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	before := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4")
	if len(before) != 2 {
		t.Fatalf("before: the set holds %v, want an address of each feed", before)
	}
	for _, f := range rows(fx.settings["feeds/ipv4"]["feeds"]) {
		f["url"], f["bindAddress"] = "http://93.184.216.34/"+str(f, "name")+".txt", "0.0.0.0" // refused before any connection
	}
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: "download", Reach: "feeds"}); err != nil {
		t.Fatal(err)
	}
	failures, err := ReadFailures(fx.state)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, f := range failures {
		codes = append(codes, f.Code)
	}
	if want := []string{"bind_address_unspecified", "bind_address_unspecified"}; !slices.Equal(codes, want) {
		t.Errorf("failures %v, want %v", codes, want)
	}
	if after := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Equal(after, before) {
		t.Errorf("the set holds %v after the failed downloads, want %v", after, before)
	}
}
