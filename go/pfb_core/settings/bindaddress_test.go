package settings

import "testing"

// Issue #5902: a platform that sends one address of either family in bindAddress, and no bindAddressV6, keeps its document as it is.
func TestABackendThatSendsOneBindAddressOfEitherFamilyLoads(t *testing.T) {
	for _, address := range []string{"", "192.0.2.9", "2001:db8::9"} {
		sent := adapterSettings()
		sent["feeds/ipv4"].(map[string]any)["groups"].([]any)[0].(map[string]any)["bindAddress"] = address
		st := loadFake(t, newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7, "settings": sent})), 0)
		v, err := st.GetClear("feeds/ipv4")
		if err != nil {
			t.Fatal(err)
		}
		if group := v["groups"].([]any)[0].(map[string]any); group["bindAddress"] != address || group["bindAddressV6"] != "" {
			t.Errorf("%q loads as bindAddress %v and bindAddressV6 %v, want it and none", address, group["bindAddress"], group["bindAddressV6"])
		}
	}
}

func TestABackendThatSendsAnAddressOfEachFamilyLoads(t *testing.T) {
	for _, address := range []string{"192.0.2.9", ""} {
		sent := adapterSettings()
		group := sent["feeds/ipv4"].(map[string]any)["groups"].([]any)[0].(map[string]any)
		group["bindAddress"], group["bindAddressV6"] = address, "2001:db8::9"
		st := loadFake(t, newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7, "settings": sent})), 0)
		v, err := st.GetClear("feeds/ipv4")
		if err != nil {
			t.Fatal(err)
		}
		if group := v["groups"].([]any)[0].(map[string]any); group["bindAddress"] != address || group["bindAddressV6"] != "2001:db8::9" {
			t.Errorf("%q and 2001:db8::9 load as %v and %v", address, group["bindAddress"], group["bindAddressV6"])
		}
	}
}
