// Package boundary holds the dependency rule the boundary tests of Core and pfb_crowdsec share (#4303): which modules
// and which of go/go.mod's own packages a program's code may link, judged from `go list -deps` output.
package boundary

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// OwnModule is go/go.mod, the one module of pfB-DNS, pfb-core and pfb_crowdsec.
const OwnModule = "github.com/pfBlockerNG/pfBlockerNG/go"

// DepFormat prints a package's module and any replacement of it, a tab, then its import path. The module leads because
// `go list -test` prints a test variant as `pkg [pkg.test]`; the standard library has no module, so its line starts
// with the tab.
const DepFormat = "{{with .Module}}{{.Path}}{{with .Replace}} => {{.Path}}{{end}}{{end}}\t{{.ImportPath}}"

// ListDeps runs `go list -deps -f DepFormat ./...` in the test's package directory, with -test when tests is set, for
// this host and for FreeBSD (whose build-constrained files may link more), and returns the lines of each, by GOOS ("" is
// the host). `go test` puts its own toolchain first on PATH, so this lists the build it runs.
func ListDeps(t testing.TB, tests bool) map[string][]string {
	t.Helper()
	args := []string{"list", "-deps", "-f", DepFormat}
	if tests {
		args = append(args, "-test")
	}
	lines := map[string][]string{}
	for _, goos := range []string{"", "freebsd"} {
		list := exec.Command("go", append(args, "./...")...)
		if goos != "" {
			list.Env = append(os.Environ(), "GOOS="+goos)
		}
		out, err := list.Output()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				t.Fatalf("go list -deps (GOOS=%q): %v\n%s", goos, err, exit.Stderr)
			}
			t.Fatalf("go list -deps (GOOS=%q): %v", goos, err)
		}
		lines[goos] = strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	}
	return lines
}

// Violations judges DepFormat lines: a package of OwnModule outside the own package trees (import path prefixes, each
// a package and everything under it), a module that is not one of allowed (compared whole: a /v2 is another module),
// or a replaced module is a violation. who names the
// program in the messages.
func Violations(who string, deps, own, allowed []string) (violations []string) {
	for _, line := range deps {
		module, pkg, _ := strings.Cut(line, "\t")
		pkg, _, _ = strings.Cut(pkg, " ")      // `pkg [pkg.test]`: a test variant judged as the package
		pkg = strings.TrimSuffix(pkg, ".test") // the test binary's generated main package
		pkg = strings.TrimSuffix(pkg, "_test") // an external test package, `pkg_test [pkg.test]`
		switch {
		case module == "": // the standard library
		case strings.Contains(module, " => "):
			violations = append(violations, "dependency "+pkg+" of module "+module+" ("+who+" takes no replaced module)")
		case module == OwnModule:
			if !underAny(pkg, own) {
				violations = append(violations, "dependency "+pkg+" ("+who+" links no other package of "+OwnModule+")")
			}
		case !slices.Contains(allowed, module):
			violations = append(violations, "dependency "+pkg+" of module "+module+" ("+who+" takes only "+strings.Join(allowed, " and ")+")")
		}
	}
	return violations
}

func underAny(path string, roots []string) bool {
	for _, root := range roots {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}
