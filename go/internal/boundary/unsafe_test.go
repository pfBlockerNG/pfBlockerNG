package boundary

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// eachGoFile parses every Go file of go/go.mod, tests included, whatever its build constraints, and hands it to check.
func eachGoFile(t *testing.T, check func(path string, f *ast.File)) {
	t.Helper()
	root := filepath.Join("..", "..") // go/, this module's root
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		seen++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		check(path, f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 100 {
		t.Fatalf("read %d Go files under %s: the rule checked next to nothing", seen, root)
	}
}

// No Go file imports unsafe (owner, 2026-12-06, .agents/policy/coding.md "No unsafe in Go"): an exception needs the owner's
// explicit approval.
func TestNoGoFileImportsUnsafe(t *testing.T) {
	eachGoFile(t, func(path string, f *ast.File) {
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "unsafe" {
				t.Errorf("%s imports unsafe: use the standard library, golang.org/x/sys or another approved library instead", path)
			}
		}
	})
}

// Production code receives descriptors through link.ReadMsg, never net.UnixConn.ReadMsgUnix: on FreeBSD the standard
// library marks received descriptors close-on-exec only after the receive, and a program forked in between inherits them
// (#4445). Linux receives atomically either way, so only this rule keeps the Linux-only test runs from missing a return
// to ReadMsgUnix.
func TestNoProductionCodeReceivesThroughReadMsgUnix(t *testing.T) {
	eachGoFile(t, func(path string, f *ast.File) {
		if strings.HasSuffix(path, "_test.go") {
			return
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok && s.Sel.Name == "ReadMsgUnix" {
				t.Errorf("%s calls ReadMsgUnix: receive through link.ReadMsg, which takes descriptors close-on-exec", path)
			}
			return true
		})
	})
}
