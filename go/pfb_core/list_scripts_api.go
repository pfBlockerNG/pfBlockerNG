package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// listScripts is Core's store of list scripts (#4454): the built-ins of the feeds bundle (#5692), searched first, and the
// admin's, changed only through ListListScripts, ReadListScript, SaveListScript and DeleteListScript. A
// feed names its script by bare file name, which an Update looks up in dirs().
type listScripts struct {
	builtin string // <state-dir>/builtin_scripts, which ship fills
	admin   string // <state-dir>/list_scripts
}

func (s listScripts) dirs() []string {
	return []string{s.builtin, s.admin}
}

// scriptName is a list script's bare file name, stripped of white space: a group prefix and a language suffix, no path.
func scriptName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	stem, ok := "", false
	for _, ext := range []string{".star", ".sh", ".py"} {
		if s, found := strings.CutSuffix(name, ext); found {
			stem, ok = s, true
		}
	}
	ok = ok && len(name) <= 255 && plainName(name) && utf8.ValidString(name) && strings.IndexFunc(name, func(r rune) bool { return unicode.In(r, unicode.C) }) < 0 &&
		slices.ContainsFunc([]string{"ip_pre_", "ip_post_", "dnsbl_pre_", "dnsbl_post_"}, func(p string) bool { return strings.HasPrefix(stem, p) })
	if !ok {
		return "", newError(codeInvalidArgument, "no such list script name", fieldError{Field: "name",
			Message: "must be one file name: ip_pre_, ip_post_, dnsbl_pre_ or dnsbl_post_, then a name and .star, .sh or .py"})
	}
	return name, nil
}

// reservedScript matches the list-script names kept for the scripts pfBlockerNG ships (#5137), so one shipped later never takes
// an admin's: pfB_ after the group prefix, in any letter case.
var reservedScript = regexp.MustCompile(`^(ip|dnsbl)_(pre|post)_(?i:pfB_)`)

// ship makes the built-ins those of scripts. An Update that an earlier Core started may still read them, so a file changes at
// once or not at all, and one that is right already stays. The set does not change at once, and a file that cannot be written
// keeps no other from it: a list whose script is then missing fails (feedstage.ShippedPreScript).
func (s listScripts) ship(scripts map[string]string) error {
	entries, err := os.ReadDir(s.builtin)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	for _, e := range entries { // first, as this frees space for the rest
		if _, ok := scripts[e.Name()]; !ok {
			err = errors.Join(err, os.RemoveAll(filepath.Join(s.builtin, e.Name())))
		}
	}
	for name, content := range scripts {
		if old, err := os.ReadFile(filepath.Join(s.builtin, name)); err == nil && string(old) == content {
			continue
		}
		err = errors.Join(err, writeScript(s.builtin, name, content, 0o644, false))
	}
	return err
}

// builtinHas is whether name is one of the built-ins.
func (s listScripts) builtinHas(name string) bool {
	info, err := os.Lstat(filepath.Join(s.builtin, name))
	return err == nil && info.Mode().IsRegular()
}

// listed is the valid script names of dir, regular files only, sorted.
func listed(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, newError(codeUnavailable, "the list scripts cannot be read: "+err.Error())
	}
	var names []string
	for _, e := range entries {
		if n, err := scriptName(e.Name()); err == nil && n == e.Name() && e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

type scriptEntry struct {
	Name    string `json:"name"`
	Builtin bool   `json:"builtin"`
}

func (s listScripts) wrap(methods map[string]method) {
	methods["ListListScripts"] = method{call: func(_ context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		scripts := []scriptEntry{}
		for _, d := range []struct {
			dir     string
			builtin bool
		}{{s.builtin, true}, {s.admin, false}} {
			names, err := listed(d.dir)
			if err != nil {
				return nil, err
			}
			for _, n := range names {
				if d.builtin || !s.builtinHas(n) {
					scripts = append(scripts, scriptEntry{Name: n, Builtin: d.builtin})
				}
			}
		}
		return map[string][]scriptEntry{"scripts": scripts}, nil
	}}
	methods["ReadListScript"] = method{call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			Name string `json:"name"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		name, err := scriptName(p.Name)
		if err != nil {
			return nil, err
		}
		builtin := s.builtinHas(name)
		dir := s.admin
		if builtin {
			dir = s.builtin
		}
		f, _, err := openRegular(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		content, err := io.ReadAll(f)
		if err != nil {
			return nil, newError(codeUnavailable, "the list script cannot be read: "+err.Error())
		}
		return struct {
			Name    string `json:"name"`
			Builtin bool   `json:"builtin"`
			Content string `json:"content"`
		}{name, builtin, string(content)}, nil
	}}
	methods["SaveListScript"] = method{mutating: true, call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string `json:"requestId"`
			Name      string `json:"name"`
			Content   string `json:"content"`
			Create    bool   `json:"create"` // refuse a name the admin already has
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		name, err := scriptName(p.Name)
		if err != nil {
			return nil, err
		}
		if reservedScript.MatchString(name) {
			return nil, newError(codeInvalidArgument, "names with pfB_ after the group prefix, in any letter case, are reserved for the scripts pfBlockerNG ships",
				fieldError{Field: "name", Message: "must not have pfB_ after the group prefix"})
		}
		mode := os.FileMode(0o755) // a shell or Python script runs; a Starlark one Core reads
		if strings.HasSuffix(name, ".star") {
			mode = 0o644
		}
		if err := writeScript(s.admin, name, p.Content, mode, p.Create); p.Create && errors.Is(err, fs.ErrExist) {
			return nil, newError(codeConflict, "a list script has that name")
		} else if err != nil {
			return nil, newError(codeUnavailable, "the list script cannot be saved: "+err.Error())
		}
		return struct{}{}, nil
	}}
	methods["DeleteListScript"] = method{mutating: true, call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string `json:"requestId"`
			Name      string `json:"name"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		name, err := scriptName(p.Name)
		if err != nil {
			return nil, err
		}
		if s.builtinHas(name) {
			return nil, newError(codeConflict, "a built-in list script cannot be deleted")
		}
		if err := syscall.Unlink(filepath.Join(s.admin, name)); errors.Is(err, fs.ErrNotExist) {
			return nil, newError(codeNotFound, "no such list script")
		} else if err != nil {
			return nil, newError(codeUnavailable, "the list script cannot be deleted: "+err.Error())
		}
		return struct{}{}, nil
	}}
}

// writeScript writes content to dir/name through a temporary file renamed over it, so an Update never runs half a script. With
// create the file is linked there instead, which fails with fs.ErrExist when dir already has name.
func writeScript(dir, name, content string, mode os.FileMode, create bool) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".save-*")
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	place := os.Rename
	if create {
		place = os.Link
	}
	if err == nil {
		err = place(f.Name(), filepath.Join(dir, name))
	}
	if err != nil || create {
		os.Remove(f.Name())
	}
	return err
}
