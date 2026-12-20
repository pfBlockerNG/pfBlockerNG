package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// coreFiles is every non-test Go file of Core, parsed, by its path from go/pfb_core.
func coreFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	files := map[string]*ast.File{}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		files[strings.TrimPrefix(path, "../")] = f
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// named reports whether e is the type or function name of package pkg, which the file f itself may belong to.
func named(f *ast.File, e ast.Expr, pkg, name string) bool {
	switch e := e.(type) {
	case *ast.Ident:
		return f.Name.Name == pkg && e.Name == name
	case *ast.SelectorExpr:
		x, ok := e.X.(*ast.Ident)
		return ok && x.Name == pkg && e.Sel.Name == name
	}
	return false
}

var verb = regexp.MustCompile(`%(?:\[(\d)\])?([a-z])`)

// docRow is the row of the protocol note for a reason.New call: its code, its params with their types, and its English with
// each param in place.
func docRow(t *testing.T, call *ast.CallExpr) (code, row string) {
	t.Helper()
	args := make([]string, len(call.Args))
	for i, a := range call.Args {
		lit, ok := a.(*ast.BasicLit)
		if !ok {
			t.Fatalf("argument %d of reason.New is no literal", i+1)
		}
		args[i], _ = strconv.Unquote(lit.Value)
	}
	code, format, params := args[0], args[1], args[2:]
	types := make([]string, len(params))
	next := 0
	text := verb.ReplaceAllStringFunc(format, func(v string) string {
		m := verb.FindStringSubmatch(v)
		if m[1] != "" {
			next, _ = strconv.Atoi(m[1])
		} else {
			next++
		}
		if next > len(params) {
			t.Fatalf("%s: the text %q takes more than its params %q", code, format, params)
		}
		types[next-1] = map[string]string{"d": "number", "v": "list of strings", "s": "string", "q": "string"}[m[2]]
		if m[2] == "q" {
			return `"{` + params[next-1] + `}"`
		}
		return "{" + params[next-1] + "}"
	})
	for i, p := range params {
		if types[i] == "" {
			t.Errorf("%s: the text %q does not use the param %q", code, format, p)
		}
		params[i] = fmt.Sprintf("`%s` (%s)", p, types[i])
	}
	return code, strings.Replace(fmt.Sprintf("| `%s` | %s | `%s` |", code, strings.Join(params, ", "), text), "|  |", "| |", 1)
}

// #5120: a client looks its text up by the code, so the protocol note lists every code with its params, and no other.
func TestTheProtocolNoteListsEveryCode(t *testing.T) {
	want := map[string]string{}
	for path, f := range coreFiles(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && named(f, call.Fun, "reason", "New") {
				code, row := docRow(t, call)
				if !regexp.MustCompile(`^[a-z]+(?:_[a-z]+)*$`).MatchString(code) {
					t.Errorf("%s: the code %q is not lower snake case", path, code)
				}
				if want[code] != "" {
					t.Errorf("%s: the code %s stands for two sentences", path, code)
				}
				want[code] = row
			}
			return true
		})
	}
	if len(want) == 0 {
		t.Fatal("no reason.New call found")
	}
	note, err := os.ReadFile("../../../docs/misc/core-api-protocol.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(note), "\n### Codes of the settings checks\n")
	if !found {
		t.Fatal(`the note has no section "Codes of the settings checks"`)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	section, _, _ = strings.Cut(section, "\n### ")
	listed := regexp.MustCompile("(?m)^\\| `.*$").FindAllString(section, -1)
	for _, code := range slices.Sorted(maps.Keys(want)) {
		if !slices.Contains(listed, want[code]) {
			t.Errorf("the note lacks the row\n%s", want[code])
		}
	}
	for _, row := range listed {
		if code := strings.Split(row, "`")[1]; want[code] != row {
			t.Errorf("the note has a row that is no code's (or twice, or worded otherwise)\n%s", row)
		}
	}
	if len(listed) != len(want) {
		t.Errorf("the note lists %d codes, Core has %d", len(listed), len(want))
	}
}

// #5120: a new check cannot answer without a code: every field error is made by at (staleAt for a conflict's, refuse for one of clientpolicy) from a
// reason.Kind, so no other code writes one out, not even an empty one to fill in. The adapter's bare message is the one exception, and at gives it its code.
func TestEveryFieldErrorHasACode(t *testing.T) {
	type written struct{ pkg, kind string }
	makers := map[written]struct{ path, fn string }{
		{"settings", "FieldError"}:     {"settings/reasons.go", "at"},
		{"settings", "ConflictError"}:  {"settings/reasons.go", "staleAt"},
		{"clientpolicy", "FieldError"}: {"clientpolicy/validate.go", "refuse"},
	}
	made := 0
	for path, f := range coreFiles(t) {
		for _, decl := range f.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			check := func(w written, lit *ast.CompositeLit) {
				field := len(lit.Elts) == 0 || slices.ContainsFunc(lit.Elts, func(e ast.Expr) bool {
					kv, ok := e.(*ast.KeyValueExpr)
					if !ok {
						return true // positional: it sets every field
					}
					key, _ := kv.Key.(*ast.Ident)
					return w.kind == "FieldError" || key != nil && key.Name == "Field"
				})
				switch {
				case !field:
				case fn != nil && path == makers[w].path && fn.Name.Name == makers[w].fn:
					made++
				case fn != nil && path == "settings/adapter.go" && fn.Name.Name == "refusal":
				default:
					t.Errorf("%s writes out a %s: make it with %s, from a reason with a code", path, w.kind, makers[w].fn)
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				for w := range makers {
					if named(f, lit.Type, w.pkg, w.kind) {
						check(w, lit)
					}
					if list, ok := lit.Type.(*ast.ArrayType); ok && named(f, list.Elt, w.pkg, w.kind) {
						for _, e := range lit.Elts {
							if elided, ok := e.(*ast.CompositeLit); ok && elided.Type == nil {
								check(w, elided)
							}
						}
					}
				}
				if named(f, lit.Type, "reason", "Reason") && path != "internal/reason/reason.go" {
					t.Errorf("%s writes out a Reason: make it with a Kind's With", path)
				}
				return true
			})
		}
	}
	if made != len(makers) {
		t.Errorf("found %d of the %d makers: the scan does not see them", made, len(makers))
	}
}

// #5120: what Core says in its log and its errors stays the field and the message, without the code and the params.
func TestAValidationErrorReadsAsBefore(t *testing.T) {
	st, _ := initialized(t)
	_, err := st.Save(t.Context(), 1, changes(t, `{"dns": {"decisionCacheMax": 1}}`))
	if want := "1 invalid settings, first {dns.decisionCacheMax must be at least 1000}"; err == nil || err.Error() != want {
		t.Errorf("the save says %v, want %q", err, want)
	}
}

// #5120: the code and the params are Core's own: an adapter's reply that sends them is refused, as any member Core does not know.
func TestAnAdapterCannotSetACode(t *testing.T) {
	for _, member := range []string{`"code":"required"`, `"params":{"a":1}`} {
		_, err := parseReply([]byte(`{"version":1,"error":{"code":"invalid_argument","message":"m","fieldErrors":[{"field":"f","message":"m",` + member + `}]}}`))
		if isBackendError(err) == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s: %v, want the reply refused", member, err)
		}
	}
}

// The two refusals the schema and the API's own revision check keep from being reached still answer a code.
func TestTheRefusalsNoDocumentReachesHaveACode(t *testing.T) {
	if _, why := decode(Field{Type: "x"}, json.RawMessage(`1`)); why == nil || why.Code != "unsupported_type" || why.Params["type"] != "x" ||
		why.Message != `field type "x" is not supported` {
		t.Errorf("an unknown type answers %+v", why)
	}
	_, err := NewFileBackend(t.TempDir()).Write(t.Context(), 3, nil, nil)
	var c *ConflictError
	if !errors.As(err, &c) || c.Code != "stale_file_revision" || c.Message != "settings.json is at revision 0, not 3" {
		t.Fatalf("a write at another revision answers %+v", err)
	}
	if got, _ := json.Marshal(c.Params); !bytes.Equal(got, []byte(`{"current":0,"expected":3,"file":"settings.json"}`)) {
		t.Errorf("params %s", got)
	}
}

// #5120: a list without errors is no refusal, whether a check answers nil or an empty list, and a check's own list stays as it is, so
// that one it answers twice is not prefixed twice.
func TestUnderPrefixesACopyAndAnswersNilForNoErrors(t *testing.T) {
	one := []FieldError{at("name", required.With())}
	for _, tc := range []struct {
		name     string
		errs     []FieldError
		in, want []string // fields
	}{
		{"nil", nil, nil, nil},
		{"empty", []FieldError{}, nil, nil},
		{"one", one, []string{"name"}, []string{"dns.name"}},
		{"the same again", one, []string{"name"}, []string{"dns.name"}},
	} {
		got := under("dns.", tc.errs)
		if (got == nil) != (tc.want == nil) || !slices.Equal(fieldsOf(got), tc.want) || !slices.Equal(fieldsOf(tc.errs), tc.in) {
			t.Errorf("%s: under = %#v, its input now %#v; want fields %q and the input's still %q", tc.name, got, tc.errs, tc.want, tc.in)
		}
	}
}

func fieldsOf(errs []FieldError) (fields []string) {
	for _, e := range errs {
		fields = append(fields, e.Field)
	}
	return fields
}
