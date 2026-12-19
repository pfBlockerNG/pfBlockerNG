package resources

import (
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// Scenario (#4974): the metrics read how many entries each set holds. Given sets, an empty one, a removed one and an aggregate,
// Entries answers the sets under the prefix from the index alone: bodies that are gone change nothing.
func TestEntriesCountsTheSetsOfAPrefixFromTheIndexAlone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := Open(dir)
	for id, members := range map[string][]string{"ip-set/Abuse/ipv4": {"192.0.2.1", "192.0.2.2"}, "ip-set/Empty/ipv6": {},
		"ip-set/Gone/ipv4": {"192.0.2.3"}, "ip-aggregate/deny/ipv4": {"192.0.2.1"}} {
		if _, err := s.Publish(id, members, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Remove("ip-set/Gone/ipv4"); err != nil {
		t.Fatal(err)
	}
	bodies, err := filepath.Glob(filepath.Join(dir, "*.body"))
	if err != nil || len(bodies) == 0 {
		t.Fatalf("the store holds no body: %v", err)
	}
	for _, body := range bodies {
		if err := os.Remove(body); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Entries("ip-set/")
	if want := map[string]int{"ip-set/Abuse/ipv4": 2, "ip-set/Empty/ipv6": 0}; err != nil || !maps.Equal(got, want) {
		t.Errorf("Entries = %v, %v; want %v", got, err, want)
	}
}

// Scenario (#4974): a store nothing was published into has no sets, and reading makes nothing; an index that cannot be read is an
// error, and the read leaves it for the writer to settle.
func TestEntriesNeitherCreatesNorRepairs(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "store")
	if got, err := Open(dir).Entries("ip-set/"); err != nil || len(got) != 0 {
		t.Errorf("without a store: %v, %v; want none", got, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the read made the store: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	index, body := filepath.Join(dir, indexName), filepath.Join(dir, "ip-set~A~ipv4.1.body")
	for _, path := range []string{index, body} {
		if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := Open(dir).Entries("ip-set/"); err == nil {
		t.Errorf("with a corrupt index: %v, want an error", got)
	}
	for _, path := range []string{index, body} {
		if b, err := os.ReadFile(path); err != nil || string(b) != "{bad" {
			t.Errorf("the read changed %s: %q, %v", path, b, err)
		}
	}
}
