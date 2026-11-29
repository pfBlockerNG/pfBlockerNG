package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The Core boundary (map #3813): Core runs unchanged off pfSense, so its code imports nothing but the standard library, its
// own packages and the owner-approved modules of allowedModules, and names no pfSense path. A path reaches Core only as a flag value. Every non-test Go file of Core's packages is read,
// whatever its build constraints, so a file built only for FreeBSD is held to the rule on any host.

const (
	ownModule  = "github.com/pfBlockerNG/pfBlockerNG/go" // go/go.mod, which Core shares (#4303)
	coreModule = ownModule + "/pfb_core"
)

// The owner-approved module list (.agents/policy/coding.md "Third-party libraries"): a library comes from a reputable
// source or is a thoroughly reviewed pfBlockerNG fork, and joins this list only with the owner's approval of that library.
// golang.org/x/net and x/text: the feed parser's UTS #46 conversion (#3906); x/sys: xxh3's CPU detection; all three
// at the versions go/go.mod pins for pfB-DNS too. github.com/zeebo/xxh3: the xxh128 feed digest the PHP side
// writes (#3925), upstream at a pinned commit since it took the fork's CPU-detection change (owner, 2026-11-24, #4036),
// the version pfB-DNS checks Core's resource digests with. go4.org/netipx: IP set union and subtraction (#4033), at a pinned
// pseudo-version. github.com/oschwald/maxminddb-golang/v2: dMax's country lookup (#4038, owner
// decision of 2026-11-23), the same reader pfB-DNS uses.
var allowedModules = []string{"golang.org/x/net", "golang.org/x/sys", "golang.org/x/text", "github.com/zeebo/xxh3", "go4.org/netipx",
	"github.com/oschwald/maxminddb-golang/v2", "github.com/gaissmai/bart"}

func moduleAllowed(path string) bool {
	for _, m := range allowedModules {
		if path == m || strings.HasPrefix(path, m+"/") {
			return true
		}
	}
	return false
}

// Prefixes of the pfSense host's own trees, and words that only a pfSense-bound value contains (compared lowercased).
var pfSensePathMarks = []string{
	"/usr/local/", "/var/", "/etc/", "/conf/", "/cf/", "/boot/", "/root/", "/tmp/",
	"config.xml", "pfsense", "pfblockerng.inc", "rc.d/",
}

// stringConst is the value of e when it is a string literal or a + of them, and false for anything else.
// shortcut: named constants and fmt.Sprintf results are not folded; upgrade if Core ever builds paths that way.
func stringConst(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		value, err := strconv.Unquote(e.Value)
		if err != nil {
			value = e.Value
		}
		return value, true
	case *ast.ParenExpr:
		return stringConst(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		x, okX := stringConst(e.X)
		y, okY := stringConst(e.Y)
		return x + y, okX && okY
	}
	return "", false
}

// namesPfSensePath reports whether value holds a mark or is a pfSense tree itself: a mark without its trailing slash.
func namesPfSensePath(value string) bool {
	lower := strings.ToLower(value)
	for _, mark := range pfSensePathMarks {
		if strings.Contains(lower, mark) || (mark[0] == '/' && lower == strings.TrimSuffix(mark, "/")) {
			return true
		}
	}
	return false
}

// boundaryViolations lists every import outside the standard library, Core's packages and allowedModules, and every
// string constant (a literal or a + of literals) naming a pfSense path, of the non-test Go files under root; files
// counts what was read.
func boundaryViolations(t *testing.T, root string) (violations []string, files int) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			first, _, _ := strings.Cut(p, "/")
			if strings.Contains(first, ".") && p != coreModule && !strings.HasPrefix(p, coreModule+"/") && !moduleAllowed(p) {
				violations = append(violations, fset.Position(imp.Pos()).String()+": imports "+p)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			value, isConst := stringConst(e)
			if !isConst {
				return true
			}
			if namesPfSensePath(value) {
				violations = append(violations, fset.Position(e.Pos()).String()+": pfSense path literal "+strconv.Quote(value))
			}
			return false // a constant is judged whole, once: never again by its operands
		})
		return nil
	})
	if err != nil {
		t.Fatalf("reading Core's packages: %v", err)
	}
	return violations, files
}

// depViolations judges the packages Core's code links, as `go list -deps` prints them (depFormat): one of go/go.mod's
// own module outside Core's packages, a module outside allowedModules, or a replaced module is a violation. Core
// shares go/go.mod with pfB-DNS and pfb_crowdsec (#4303), so the modules Core links, not that go.mod's requirements,
// are what the rule holds to the list.
func depViolations(deps []string) (violations []string) {
	for _, line := range deps {
		fields := strings.Fields(line)
		switch {
		case len(fields) < 2: // the standard library: no module
		case len(fields) > 2:
			violations = append(violations, "dependency "+line+" (Core takes no replaced module)")
		case fields[1] == ownModule:
			if fields[0] != coreModule && !strings.HasPrefix(fields[0], coreModule+"/") {
				violations = append(violations, "dependency "+fields[0]+" (Core links no other package of "+ownModule+")")
			}
		case !moduleAllowed(fields[1]):
			violations = append(violations, "dependency "+fields[0]+" of module "+fields[1]+" (Core takes only "+strings.Join(allowedModules, " and ")+")")
		}
	}
	return violations
}

// depFormat prints a package's import path, then its module and any replacement of it.
const depFormat = "{{.ImportPath}}{{with .Module}} {{.Path}}{{with .Replace}} => {{.Path}}{{end}}{{end}}"

func TestCoreImportsNothingPfSenseSpecificAndNamesNoPfSensePath(t *testing.T) {
	violations, files := boundaryViolations(t, ".")
	if files == 0 {
		t.Fatal("no Core Go file was read: the boundary test checked nothing")
	}
	// `go test` puts its own toolchain first on PATH, so this lists the build it runs: for this host and for FreeBSD,
	// whose build-constrained files may link more.
	for _, goos := range []string{"", "freebsd"} {
		list := exec.Command("go", "list", "-deps", "-f", depFormat, "./...")
		if goos != "" {
			list.Env = append(os.Environ(), "GOOS="+goos)
		}
		out, err := list.Output()
		if err != nil {
			t.Fatalf("go list -deps (GOOS=%q): %v", goos, err)
		}
		deps := strings.Split(strings.TrimSpace(string(out)), "\n")
		if !slices.Contains(deps, coreModule+" "+ownModule) {
			t.Fatalf("go list -deps (GOOS=%q) did not list %s: the dependency rule checked nothing", goos, coreModule)
		}
		violations = append(violations, depViolations(deps)...)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// The rule on synthetic packages and dependency lists: the modules of allowedModules, in imports and in the packages
// Core links, are the only third-party code Core may take; everything else, lookalikes, the retired xxh3 fork, other
// go4.org modules and pfB-DNS's packages included, still fails.
func TestBoundaryRuleAllowsOnlyTheNamedModules(t *testing.T) {
	const idnImport = "import _ \"golang.org/x/net/idna\"\n"
	cases := []struct {
		name, deps, src string // deps: `go list -deps -f depFormat` lines, separated by ";"
		want            string // "" = clean, else a substring of the one expected violation
	}{
		{"stdlib only", "strings", "import _ \"strings\"\n", ""},
		{"x/net import and dependency", "golang.org/x/net/idna golang.org/x/net;golang.org/x/text/unicode/norm golang.org/x/text", idnImport, ""},
		{"Core's own package", coreModule + "/feedparse " + ownModule, "import _ \"" + coreModule + "/feedparse\"\n", ""},
		{"x/text import", "", "import _ \"golang.org/x/text/unicode/norm\"\n", ""},
		{"other module linked", "github.com/pires/go-proxyproto github.com/pires/go-proxyproto", "", "of module github.com/pires/go-proxyproto"},
		{"other module linked beside an allowed one", "golang.org/x/net/idna golang.org/x/net;github.com/pires/go-proxyproto github.com/pires/go-proxyproto", "", "of module github.com/pires/go-proxyproto"},
		{"pfB-DNS package linked", ownModule + "/pfb_dns_gateway/decider " + ownModule, "", "Core links no other package"},
		{"lookalike of Core's packages linked", coreModule + "x/a " + ownModule, "", "Core links no other package"},
		{"x/sys linked", "golang.org/x/sys/cpu golang.org/x/sys", "", ""},
		{"x/sys imported", "", "import _ \"golang.org/x/sys/cpu\"\n", ""},
		{"xxh3 import and dependency", "github.com/zeebo/xxh3 github.com/zeebo/xxh3", "import _ \"github.com/zeebo/xxh3\"\n", ""},
		{"other golang.org/x module linked", "golang.org/x/crypto/ssh golang.org/x/crypto", "", "of module golang.org/x/crypto"},
		{"the retired xxh3 fork linked", "github.com/pfBlockerNG/xxh3 github.com/pfBlockerNG/xxh3", "", "of module github.com/pfBlockerNG/xxh3"},
		{"lookalike of xxh3 linked", "github.com/zeebo/xxh3x github.com/zeebo/xxh3x", "", "of module github.com/zeebo/xxh3x"},
		{"other module imported", "", "import _ \"github.com/pires/go-proxyproto\"\n", "imports github.com/pires/go-proxyproto"},
		{"pfB-DNS package imported", "", "import _ \"" + ownModule + "/pfb_dns_gateway/decider\"\n", "imports " + ownModule + "/pfb_dns_gateway/decider"},
		{"other golang.org/x module imported", "", "import _ \"golang.org/x/crypto/ssh\"\n", "imports golang.org/x/crypto/ssh"},
		{"the retired xxh3 fork imported", "", "import _ \"github.com/pfBlockerNG/xxh3\"\n", "imports github.com/pfBlockerNG/xxh3"},
		{"lookalike of xxh3 imported", "", "import _ \"github.com/zeebo/xxh3x\"\n", "imports github.com/zeebo/xxh3x"},
		{"lookalike module path", "", "import _ \"golang.org/x/netx/idna\"\n", "imports golang.org/x/netx/idna"},
		{"netipx import and dependency", "go4.org/netipx go4.org/netipx", "import _ \"go4.org/netipx\"\n", ""},
		{"other go4.org module linked", "go4.org/mem go4.org/mem", "", "of module go4.org/mem"},
		{"other go4.org module imported", "", "import _ \"go4.org/mem\"\n", "imports go4.org/mem"},
		{"lookalike of netipx imported", "", "import _ \"go4.org/netipxx\"\n", "imports go4.org/netipxx"},
		{"replace", "golang.org/x/net/idna golang.org/x/net => ../net", "", "golang.org/x/net => ../net (Core takes no replaced module)"},
		{"pfSense path", "", "var _ = \"/usr/local/etc\"\n", "pfSense path literal"},
		{"etc tree named without its trailing slash", "", "var _ = \"/etc\"\n", "pfSense path literal"},
		{"var tree named without its trailing slash", "", "var _ = \"/var\"\n", "pfSense path literal"},
		{"usr local tree named without its trailing slash", "", "var _ = \"/usr/local\"\n", "pfSense path literal"},
		{"pfSense path split by a constant concatenation", "", "var _ = \"/usr/lo\" + \"cal/etc\"\n", "pfSense path literal"},
		{"pfSense tree split by a three-part concatenation", "", "var _ = \"/us\" + \"r/lo\" + \"cal\"\n", "pfSense path literal"},
		{"a concatenation whose operand names a tree is one violation", "", "var _ = \"/etc\" + \"/x\"\n", "pfSense path literal"},
		{"pfSense path split by a parenthesised concatenation", "", "var _ = (\"/usr/lo\") + \"cal/etc\"\n", "pfSense path literal"},
		{"pfSense tree as a filepath.Join element", "", "import \"path/filepath\"\n\nvar _ = filepath.Join(\"/etc\", \"x\")\n", "pfSense path literal"},
		{"root alone is no pfSense path", "", "var _ = \"/\"\n", ""},
		{"the API route prefix is no pfSense path", "", "var _ = \"/v1/\"\n", ""},
		{"a bare word etc is no pfSense path", "", "var _ = \"etc\"\n", ""},
		{"a media type is no pfSense path", "", "var _ = \"application/json\"\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n\n"+c.src), 0o600); err != nil {
				t.Fatal(err)
			}
			violations, files := boundaryViolations(t, dir)
			if files != 1 {
				t.Fatalf("read %d files, want 1", files)
			}
			if c.deps != "" {
				violations = append(violations, depViolations(strings.Split(c.deps, ";"))...)
			}
			switch {
			case c.want == "" && len(violations) != 0:
				t.Errorf("want no violation, got %q", violations)
			case c.want != "" && (len(violations) != 1 || !strings.Contains(violations[0], c.want)):
				t.Errorf("want one violation containing %q, got %q", c.want, violations)
			}
		})
	}
}
