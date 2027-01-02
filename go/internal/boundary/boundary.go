// Package boundary holds the dependency rule Core's and the Outpost's boundary tests use (#4303): which modules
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

// OwnModule is go/go.mod, the one module of pfb-core and its tools.
const OwnModule = "github.com/pfBlockerNG/pfBlockerNG/go"

// AllowedModules is the owner-approved module list Core and the Outpost both link from (.agents/policy/coding.md
// "Third-party libraries", one rule for both, owner 2026-12-06): a library comes from a reputable source or is a
// thoroughly reviewed pfBlockerNG fork, is pinned, and joins this list only with the owner's approval of that library.
// golang.org/x/net and x/text: the feed parser's UTS #46 conversion (#3906); x/sys: xxh3's CPU detection; all three
// at the versions go/go.mod pins for pfB-DNS too. github.com/zeebo/xxh3: the xxh128 feed digest the PHP side
// writes (#3925), upstream since it took the fork's CPU-detection change (owner, 2026-11-24, #4036; tagged from v1.2.0),
// the version pfB-DNS checks Core's resource digests with. go4.org/netipx: IP set union and subtraction (#4033), at a pinned
// pseudo-version. github.com/oschwald/maxminddb-golang/v2: dMax's country lookup (#4038, owner
// decision of 2026-11-23), the same reader pfB-DNS uses. pfB-DNS's modules, approved as a set when its packages became
// Core's (#4303, owner decisions for slice B of 2026-11-30; they shipped in pfb-dns before): quic-go (DoQ), go-proxyproto
// (PROXYv2 to Unbound and from DoH front ends) and golang.org/x/crypto (quic-go's TLS). The forwarder (#4298): maypok86/otter/v2
// (the reply cache, owner-approved 2026-12-01) and quic-go/qpack, which quic-go's own HTTP/3 (upstream DoH3) needs. The stats
// databases' SQLite driver, github.com/ncruces/go-sqlite3 with the modules it links (go-sqlite3-wasm, julianday), replaced
// modernc.org/sqlite (owner decision of 2026-12-01, #4355). go.starlark.net: the interpreter for .star list scripts, at a
// pinned pseudo-version (owner-approved 2026-12-02, #4365). github.com/blevesearch/vellum: the map of the listed DNSBL names
// (owner-approved 2027-01-01, #6819), with bits-and-blooms/bitset (which it links) and blevesearch/mmap-go (read-only snapshot mapping, #6885). The nftables Outpost's own modules (#5115) are approved for that
// program alone: its boundary test lists them.
var AllowedModules = []string{"golang.org/x/net", "golang.org/x/sys", "golang.org/x/text", "github.com/zeebo/xxh3", "go4.org/netipx",
	"github.com/oschwald/maxminddb-golang/v2", "github.com/gaissmai/bart",
	"github.com/quic-go/quic-go", "github.com/pires/go-proxyproto", "golang.org/x/crypto",
	"github.com/ncruces/go-sqlite3", "github.com/ncruces/go-sqlite3-wasm/v6", "github.com/ncruces/julianday",
	"github.com/maypok86/otter/v2", "github.com/quic-go/qpack", "go.starlark.net",
	"github.com/blevesearch/vellum", "github.com/bits-and-blooms/bitset", "github.com/blevesearch/mmap-go"}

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
