package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A write-back the adapter refuses leaves the stored values raw. Every later write must still name the stored value each clean
// one came from, or the adapter cannot find the stored group and adds a new one without its own keys (issue #3977).
func TestAWriteAfterARefusedWriteBackStillNamesTheStoredValues(t *testing.T) {
	value := map[string]any{"feeds": []any{map[string]any{"id": feedA, "name": "PfbFeed1", "url": "https://feed.example/list"}},
		"groups": []any{map[string]any{"name": "Pfb Group!", "action": "Deny_Inbound", "entries": []any{map[string]any{"ref": feedA}}}}}
	f := newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7,
		"settings": map[string]any{"feeds/ipv4": value}}))
	// Given an adapter that refuses every write, as one that is busy does, and keeps each write it was asked for
	f.script(`cat > "$D/req"; echo run >> "$D/runs"
if grep -q '"op":"write"' "$D/req"; then cat "$D/req" >> "$D/writes"; echo >> "$D/writes"
  echo '{"version":1,"error":{"code":"unavailable","message":"busy"}}'; else cat "$D/reply"; fi`)
	st := loadFake(t, f, 0) // its write-back is refused: config.xml keeps the raw name

	// When a Save follows
	_, _ = st.Save(t.Context(), changes(t, `{"dns": {"control": true}}`))

	// Then the Save's write names the stored name the clean one came from
	b, err := os.ReadFile(filepath.Join(f.dir, "writes"))
	if err != nil {
		t.Fatal(err)
	}
	var saved string
	for _, w := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.Contains(w, `"control":true`) {
			saved = w
		}
	}
	if saved == "" {
		t.Fatalf("the Save sent no write; the adapter was asked for:\n%s", b)
	}
	if want := `"renamed":{"feeds/ipv4":{"name":{"Pfb Group!":"PfbGroup"}}}`; !strings.Contains(saved, want) {
		t.Errorf("the Save's write holds no %s:\n %s", want, saved)
	}
}
