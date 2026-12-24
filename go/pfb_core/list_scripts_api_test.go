package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// scriptRig is Core's list-script store over its two folders.
type scriptRig struct {
	logRig
	builtin, admin string
}

func newScriptRig(t *testing.T) *scriptRig {
	t.Helper()
	root := t.TempDir()
	r := &scriptRig{logRig: logRig{methods: map[string]method{}}, builtin: filepath.Join(root, "state", "builtin_scripts"),
		admin: filepath.Join(root, "state", "list_scripts")}
	listScripts{builtin: r.builtin, admin: r.admin}.wrap(r.methods)
	return r
}

type listedScript struct {
	Name    string `json:"name"`
	Builtin bool   `json:"builtin"`
}

func (r *scriptRig) list(t *testing.T) []listedScript {
	t.Helper()
	got, err := r.call(t, "ListListScripts", `{}`)
	if err != nil {
		t.Fatalf("ListListScripts: %v", err)
	}
	var listed struct {
		Scripts []listedScript `json:"scripts"`
	}
	asJSON(t, got, &listed)
	return listed.Scripts
}

func (r *scriptRig) read(t *testing.T, name string) (string, bool, error) {
	t.Helper()
	got, err := r.call(t, "ReadListScript", `{"name":"`+name+`"}`)
	if err != nil {
		return "", false, err
	}
	var read struct {
		Content string `json:"content"`
		Builtin bool   `json:"builtin"`
	}
	asJSON(t, got, &read)
	return read.Content, read.Builtin, nil
}

// WHEN an admin saves a list script through Core's API THEN Core keeps it in its own state, lists and reads it by its
// bare name, and a delete removes it; a shell script is kept executable, a Starlark one is only read (#4454).
func TestCoreStoresAdminListScriptsThroughItsAPI(t *testing.T) {
	r := newScriptRig(t)
	if got := r.list(t); len(got) != 0 {
		t.Fatalf("before any save ListListScripts = %+v, want none", got)
	}
	for name, body := range map[string]string{"ip_pre_mine.sh": "#!/bin/sh\nexit 0\n", "dnsbl_post_mine.star": "def transform(text, family):\n    return []\n"} {
		if _, err := r.call(t, "SaveListScript", `{"requestId":"s-`+name+`","name":"`+name+`","content":`+jsonString(t, body)+`}`); err != nil {
			t.Fatalf("SaveListScript %s: %v", name, err)
		}
		content, builtin, err := r.read(t, name)
		if err != nil || content != body || builtin {
			t.Errorf("ReadListScript %s = %q, builtin %t, %v; want the saved body, not built-in", name, content, builtin, err)
		}
	}
	want := []listedScript{{Name: "dnsbl_post_mine.star"}, {Name: "ip_pre_mine.sh"}}
	if got := r.list(t); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("ListListScripts = %+v, want %+v", got, want)
	}
	for name, mode := range map[string]os.FileMode{"ip_pre_mine.sh": 0o755, "dnsbl_post_mine.star": 0o644} {
		if info, err := os.Stat(filepath.Join(r.admin, name)); err != nil || info.Mode().Perm() != mode {
			t.Errorf("stored %s: %v, %v; want mode %v in Core's admin folder", name, info, err, mode)
		}
	}
	if _, err := r.call(t, "SaveListScript", `{"requestId":"s2","name":"ip_pre_mine.sh","content":"#!/bin/sh\nexit 1\n"}`); err != nil {
		t.Fatalf("SaveListScript over the saved script: %v", err)
	}
	if content, _, _ := r.read(t, "ip_pre_mine.sh"); content != "#!/bin/sh\nexit 1\n" {
		t.Errorf("after a second save ReadListScript = %q, want the new body", content)
	}
	if _, err := r.call(t, "DeleteListScript", `{"requestId":"d1","name":"ip_pre_mine.sh"}`); err != nil {
		t.Fatalf("DeleteListScript: %v", err)
	}
	if _, _, err := r.read(t, "ip_pre_mine.sh"); apiCode(err) != codeNotFound {
		t.Errorf("ReadListScript of a deleted script: %v, want not_found", err)
	}
	if _, err := r.call(t, "DeleteListScript", `{"requestId":"d2","name":"ip_pre_mine.sh"}`); apiCode(err) != codeNotFound {
		t.Errorf("DeleteListScript of a missing script: %v, want not_found", err)
	}
}

// WHEN a built-in script and an admin script are both there THEN both are listed, the built-in marked; the
// built-in's name cannot be saved or deleted, so a built-in always wins the lookup.
func TestABuiltInListScriptCannotBeReplacedOrDeleted(t *testing.T) {
	r := newScriptRig(t)
	r.write(t, filepath.Join(r.builtin, "ip_pre_pfB_AWS_EU.star"), "builtin\n")
	r.write(t, filepath.Join(r.builtin, "aws_region_prefixes.star"), "a library, no list script\n")
	if _, err := r.call(t, "SaveListScript", `{"requestId":"s1","name":"ip_post_mine.sh","content":"x"}`); err != nil {
		t.Fatal(err)
	}
	want := []listedScript{{Name: "ip_pre_pfB_AWS_EU.star", Builtin: true}, {Name: "ip_post_mine.sh"}}
	if got := r.list(t); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("ListListScripts = %+v, want %+v: built-ins first", got, want)
	}
	if content, builtin, err := r.read(t, "ip_pre_pfB_AWS_EU.star"); err != nil || content != "builtin\n" || !builtin {
		t.Errorf("ReadListScript of the built-in = %q, builtin %t, %v", content, builtin, err)
	}
	if _, err := r.call(t, "SaveListScript", `{"requestId":"s2","name":"ip_pre_pfB_AWS_EU.star","content":"mine"}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("SaveListScript over a built-in: %v, want invalid_argument", err)
	}
	if _, err := r.call(t, "DeleteListScript", `{"requestId":"d1","name":"ip_pre_pfB_AWS_EU.star"}`); apiCode(err) != codeConflict {
		t.Errorf("DeleteListScript of a built-in: %v, want conflict", err)
	}
	if _, err := os.Stat(filepath.Join(r.admin, "ip_pre_pfB_AWS_EU.star")); !os.IsNotExist(err) {
		t.Errorf("an admin copy of the built-in exists (%v), want none", err)
	}
}

// WHEN an admin saves a script whose name starts with pfB_ after the group prefix, in any letter case, THEN Core refuses it,
// built-in or not: those names are for the scripts pfBlockerNG ships, so one shipped later replaces no admin's. pfB_ anywhere
// else in a name is the admin's.
func TestListScriptNamesOfPfBlockerNGAreReserved(t *testing.T) {
	r := newScriptRig(t)
	for _, name := range []string{"ip_pre_pfB_x.star", "ip_post_pfB_x.sh", "dnsbl_pre_pfb_x.py", "dnsbl_post_PFB_.star", " ip_pre_pfB_x.star "} {
		for _, create := range []string{"false", "true"} {
			if _, err := r.call(t, "SaveListScript", `{"requestId":"r","name":"`+name+`","content":"x","create":`+create+`}`); apiCode(err) != codeInvalidArgument || !strings.Contains(err.Error(), "pfB_") {
				t.Errorf("SaveListScript %q, create %s: %v, want invalid_argument that names pfB_", name, create, err)
			}
		}
	}
	if left := r.list(t); len(left) != 0 {
		t.Errorf("ListListScripts = %+v, want none: a refused save keeps nothing", left)
	}
	for _, name := range []string{"ip_pre_mypfB_x.star", "ip_pre_pfBlocker.star", "dnsbl_pre_x_pfB_.sh"} {
		if _, err := r.call(t, "SaveListScript", `{"requestId":"a","name":"`+name+`","content":"x"}`); err != nil {
			t.Errorf("SaveListScript %q: %v, want it saved", name, err)
		}
	}
}

// Every list script Core ships has a reserved name, so none can take an admin's; a library without a group prefix is no list
// script, and no admin can save one.
func TestShippedListScriptsHaveReservedNames(t *testing.T) {
	r := newScriptRig(t)
	scripts := listScripts{builtin: r.builtin, admin: r.admin}
	bundle := feedbundle.Installed(packageShare, r.admin, t.Errorf)
	if bundle == nil {
		t.Fatal("no bundle")
	}
	if err := scripts.ship(bundle.Scripts); err != nil {
		t.Fatal(err)
	}
	names, err := listed(r.builtin)
	if err != nil || len(names) == 0 {
		t.Fatalf("shipped list scripts = %q, %v; want some", names, err)
	}
	reserved := regexp.MustCompile(`^(ip|dnsbl)_(pre|post)_pfB_.`)
	for _, name := range names {
		if !reserved.MatchString(name) {
			t.Errorf("shipped list script %q is not named <type>_pfB_*", name)
		}
	}
}

// A script is named by its bare file name: a group prefix (ip_pre_, ip_post_, dnsbl_pre_, dnsbl_post_) and a .star, .sh or
// .py suffix, never a path. Leading and trailing white space is stripped silently.
func TestListScriptNamesAreBareGroupScriptNames(t *testing.T) {
	r := newScriptRig(t)
	for _, name := range []string{"", "../ip_pre_x.sh", "ip_pre_/x.sh", "ip_pre_x.txt", "hook_pre_x.sh", "aws_region_prefixes.star",
		"ip_pre_x\\u0001.sh", "ip_pre_.."} {
		if _, err := r.call(t, "SaveListScript", `{"requestId":"s","name":"`+name+`","content":"x"}`); apiCode(err) != codeInvalidArgument {
			t.Errorf("SaveListScript %q: %v, want invalid_argument", name, err)
		}
		if _, _, err := r.read(t, name); apiCode(err) != codeInvalidArgument {
			t.Errorf("ReadListScript %q: %v, want invalid_argument", name, err)
		}
	}
	if _, err := r.call(t, "SaveListScript", `{"requestId":"w","name":"  dnsbl_pre_spaced.sh\n","content":"x"}`); err != nil {
		t.Fatalf("SaveListScript with white space around the name: %v", err)
	}
	if content, _, err := r.read(t, "dnsbl_pre_spaced.sh"); err != nil || content != "x" {
		t.Errorf("ReadListScript of the stripped name = %q, %v", content, err)
	}
}

// WHEN an Update looks up a feed's saved bare script name THEN it finds a script saved through the API, and a built-in of the
// same name first (the built-ins before the admin's).
func TestAnUpdateFindsASavedScriptByItsBareName(t *testing.T) {
	r := newScriptRig(t)
	s := listScripts{builtin: r.builtin, admin: r.admin}
	if _, err := r.call(t, "SaveListScript", `{"requestId":"s1","name":"ip_pre_mine.sh","content":"#!/bin/sh\n"}`); err != nil {
		t.Fatal(err)
	}
	if path, ok := feedparse.ResolveListScript("ip_pre_mine.sh", s.dirs()); !ok || path != filepath.Join(r.admin, "ip_pre_mine.sh") {
		t.Errorf("lookup = %q, %t; want the saved script", path, ok)
	}
	r.write(t, filepath.Join(r.builtin, "ip_pre_mine.sh"), "#!/bin/sh\n")
	if path, ok := feedparse.ResolveListScript("ip_pre_mine.sh", s.dirs()); !ok || path != filepath.Join(r.builtin, "ip_pre_mine.sh") {
		t.Errorf("lookup = %q, %t; want the built-in first", path, ok)
	}
}

// An admin file under a built-in's name (left by hand in Core's state) is never listed: the built-in wins the lookup.
func TestAnAdminScriptABuiltInShadowsIsNotListed(t *testing.T) {
	r := newScriptRig(t)
	r.write(t, filepath.Join(r.builtin, "ip_pre_pfB_AWS_EU.star"), "builtin\n")
	r.write(t, filepath.Join(r.admin, "ip_pre_pfB_AWS_EU.star"), "shadowed\n")
	want := listedScript{Name: "ip_pre_pfB_AWS_EU.star", Builtin: true}
	if got := r.list(t); len(got) != 1 || got[0] != want {
		t.Errorf("ListListScripts = %+v, want only %+v", got, want)
	}
}
