package boundary

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// DepFormat through the real `go list -test`, on a throwaway module that replaces its one dependency: the replacement
// must reach Violations, and the output must carry the test-variant and test-main forms the table test below feeds it.
func TestDepFormatThroughGoListCarriesTheReplacementAndTheTestForms(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":    "module example.test/m\n\ngo 1.21\n\nrequire example.test/r v0.0.0\n\nreplace example.test/r => ./r\n",
		"a.go":      "package a\n\nimport _ \"example.test/r\"\n",
		"a_test.go": "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
		"r/go.mod":  "module example.test/r\n\ngo 1.21\n",
		"r/r.go":    "package r\n",
	}
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list := exec.Command("go", "list", "-test", "-deps", "-f", DepFormat, "./...")
	list.Dir = dir
	list.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off", "GOPROXY=off")
	out, err := list.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	deps := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	for _, form := range []string{"example.test/m\texample.test/m [example.test/m.test]", "example.test/m\texample.test/m.test"} {
		if !slices.Contains(deps, form) {
			t.Errorf("go list -test printed no %q line:\n%s", form, out)
		}
	}
	got := Violations("m", deps, nil, []string{"example.test/m"}) // a module of its own: allowed, as Core allows x/net
	want := "dependency example.test/r of module example.test/r => ./r (m takes no replaced module)"
	if len(got) != 1 || got[0] != want {
		t.Errorf("want only %q, got %q from\n%s", want, got, out)
	}
}

func TestViolationsJudgesTestVariantsAndTheGeneratedTestMain(t *testing.T) {
	own := []string{OwnModule + "/pfb_core"}
	for _, c := range []struct {
		line string
		bad  bool
	}{
		{OwnModule + "\t" + OwnModule + "/pfb_core/feedparse [" + OwnModule + "/pfb_core/feedparse.test]", false},
		{OwnModule + "\t" + OwnModule + "/pfb_core.test", false},
		{OwnModule + "\t" + OwnModule + "/pfb_dns_gateway/coreinput [" + OwnModule + "/pfb_core.test]", true},
		{OwnModule + "\t" + OwnModule + "/pfb_corex.test", true},
		{"\tstrings [strings.test]", false},
		{OwnModule + "\t" + OwnModule + "/pfb_core_test [" + OwnModule + "/pfb_core.test]", false}, // external test package
		{OwnModule + "\t" + OwnModule + "/pfb_dns_gateway_test [" + OwnModule + "/pfb_dns_gateway.test]", true},
	} {
		if got := Violations("Core", []string{c.line}, own, nil); (len(got) == 1) != c.bad || len(got) > 1 {
			t.Errorf("%q: want violation %v, got %q", c.line, c.bad, got)
		}
	}
}

// An allowed module is matched whole: another major version, or a module under its path, is another module.
func TestViolationsMatchesAllowedModulesWhole(t *testing.T) {
	own := []string{OwnModule + "/pfb_crowdsec"}
	allowed := []string{"github.com/gaissmai/bart"}
	for _, c := range []struct {
		line string
		bad  bool
	}{
		{"github.com/gaissmai/bart\tgithub.com/gaissmai/bart/internal/art", false},
		{"github.com/gaissmai/bart/v2\tgithub.com/gaissmai/bart/v2", true},
		{"github.com/gaissmai/bartx\tgithub.com/gaissmai/bartx", true},
	} {
		if got := Violations("pfb_crowdsec", []string{c.line}, own, allowed); (len(got) == 1) != c.bad || len(got) > 1 {
			t.Errorf("%q: want violation %v, got %q", c.line, c.bad, got)
		}
	}
}
