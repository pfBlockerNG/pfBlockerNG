package settings

import (
	"maps"
	"testing"
)

// loadedBind is the bindAddress and bindAddressV6 of a feed that the platform sends with the fields bind.
func loadedBind(t *testing.T, bind map[string]any) (v4, v6 any) {
	t.Helper()
	feed := map[string]any{"id": feedA, "name": "List", "url": "https://a.example/list"}
	maps.Copy(feed, bind)
	sent := adapterSettings()
	sent["feeds/ipv4"].(map[string]any)["feeds"] = []any{feed}
	sent["feeds/ipv4"].(map[string]any)["groups"].([]any)[0].(map[string]any)["entries"] = []any{map[string]any{"ref": feedA}}
	st := loadFake(t, newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7, "settings": sent})), 0)
	v, err := st.GetClear("feeds/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	loaded := items(v, "feeds")[0]
	return loaded["bindAddress"], loaded["bindAddressV6"]
}

// Issue #5902: a platform that sends one address of either family in bindAddress, and no bindAddressV6, keeps its document as it is.
func TestABackendThatSendsOneBindAddressOfEitherFamilyLoads(t *testing.T) {
	for _, address := range []string{"", "192.0.2.9", "2001:db8::9"} {
		if v4, v6 := loadedBind(t, map[string]any{"bindAddress": address}); v4 != address || v6 != "" {
			t.Errorf("%q loads as bindAddress %v and bindAddressV6 %v, want it and none", address, v4, v6)
		}
	}
}

func TestABackendThatSendsAnAddressOfEachFamilyLoads(t *testing.T) {
	for _, address := range []string{"192.0.2.9", ""} {
		if v4, v6 := loadedBind(t, map[string]any{"bindAddress": address, "bindAddressV6": "2001:db8::9"}); v4 != address || v6 != "2001:db8::9" {
			t.Errorf("%q and 2001:db8::9 load as %v and %v", address, v4, v6)
		}
	}
}
