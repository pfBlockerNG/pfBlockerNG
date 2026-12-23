//go:build linux

package hooks_test

// A Starlark hook gets the credential sets chosen for it (issue #5490): in ctx["secrets"], on a channel of its own, and hidden
// in everything it writes.

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks/hookstest"
)

const (
	token = `123456:AbC-dEf_ghi~jk lm` // as a Telegram token, with a space a URL encodes
	other = `pa"ss\word-99`            // a quote and a backslash, which a Starlark string's repr escapes
)

// sets are the node's credential sets.
var sets = map[string]map[string]string{
	"telegram": {"token": token, "chat": "4242"},
	"other":    {"password": other, "path": "abc/def+gh=ij kl"}, // the path as a failed request prints it: abc/def+gh=ij%20kl
}

// secretRun runs the .star hooks of bodies (file name: body), each choosing the sets of chosen at its index, with sets, and
// returns the main log, the transcript and the error log.
func secretRun(t *testing.T, bodies [][2]string, chosen [][]string) (log, transcript, errs string) {
	t.Helper()
	dir := t.TempDir()
	var rows []hooks.Hook
	for i, b := range bodies {
		writeFile(t, filepath.Join(dir, b[0]), b[1], 0o644)
		rows = append(rows, hooks.Hook{When: "pre", Script: b[0], Enabled: true, Credentials: chosen[i]})
	}
	var l, tr, e bytes.Buffer
	hooks.Runner{Dir: dir, Log: &l, Transcript: &tr, Errors: &e, Grace: time.Second, Credentials: sets}.Run(context.Background(), "pre",
		rows, hooks.Context{})
	return l.String(), tr.String(), e.String()
}

// Scenario: one hook chose the set telegram, one chose none. The first reads the values of telegram's fields, as strings, and
// no other set; the second finds ctx["secrets"] empty.
func TestAStarlarkHookReadsTheCredentialSetsChosenForItAndNoOthers(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	log, _, _ := secretRun(t, [][2]string{
		{"hook_pre_a.star", `
def hook(ctx):
    s = ctx["secrets"]
    print("sets=%r fields=%r" % (sorted(s.keys()), sorted(s["telegram"].keys())))
    print("token matches=%r chat=%s" % (s["telegram"]["token"] == "` + token + `", s["telegram"]["chat"]))
`},
		{"hook_pre_b.star", "def hook(ctx):\n    print(\"none=%r\" % ctx[\"secrets\"])\n"},
	}, [][]string{{"telegram"}, nil})
	for _, want := range []string{`sets=["telegram"] fields=["chat", "token"]`, "token matches=True chat=4242", "none={}",
		"pre #0 completed", "pre #1 completed"} {
		if !strings.Contains(log, want) {
			t.Errorf("log:\n%s\nwant %q", log, want)
		}
	}
}

// Scenario: one hook chose a set the node does not have, one a set with a field without a value. Neither starts: one line
// each names the set, and the field, never a value. The next hook runs.
func TestAStarlarkHookWhoseSetIsMissingOrHasAnEmptyFieldDoesNotStart(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	saved := sets["telegram"]["chat"]
	sets["telegram"]["chat"] = ""
	t.Cleanup(func() { sets["telegram"]["chat"] = saved })
	ran := "def hook(ctx):\n    print(\"started \" + ctx[\"when\"])\n"
	log, _, errs := secretRun(t, [][2]string{{"hook_pre_a.star", ran}, {"hook_pre_b.star", ran}, {"hook_pre_c.star", ran}},
		[][]string{{"other", "absent"}, {"telegram"}, nil})
	want := "[ pfB Hook ] pre #0 script 'hook_pre_a.star' needs the credential set absent, which this node does not have; skipping\n" +
		"[ pfB Hook ] pre #1 script 'hook_pre_b.star' needs a value for chat of the credential set telegram; skipping\n" +
		"\n[ pfB Hook ] pre #2 (hook_pre_c.star, timeout 60s)\nstarted pre\n[ pfB Hook ] pre #2 completed\n"
	if log != want {
		t.Errorf("log:\n%q\nwant\n%q", log, want)
	}
	if want := "needs the credential set absent"; !strings.Contains(errs, want) || strings.Contains(errs+log, token) {
		t.Errorf("error log %q: want %q, and no value", errs, want)
	}
}

// Scenario: a hook prints its ctx, and fails on a request whose URL holds the token, which Go's error repeats. The main log,
// the transcript and the error log hold neither value in any form Core hides, and the error itself is there.
func TestAChosenSecretIsHiddenInEverythingAStarlarkHookWrites(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack() // no response: the request fails
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()
	log, transcript, errs := secretRun(t, [][2]string{{"hook_pre_a.star", `
def hook(ctx):
    s = ctx["secrets"]
    print(ctx)
    print(s["other"]["password"])
    http.get("` + srv.URL + `/bot" + s["telegram"]["token"] + "/sendMessage/" + s["other"]["path"])
`}}, [][]string{{"telegram", "other"}})
	if !strings.Contains(log, "http.get") || !strings.Contains(log, "/sendMessage") || !strings.Contains(log, "[redacted]") {
		t.Fatalf("log:\n%s\nwant the failed request, its secrets hidden", log)
	}
	for name, text := range map[string]string{"main log": log, "transcript": transcript, "error log": errs} {
		for _, secret := range []string{token, other, sets["other"]["path"]} {
			for _, form := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret), strings.ReplaceAll(url.QueryEscape(secret), "+", "%20"),
				(&url.URL{Path: secret}).EscapedPath(),
				strings.ReplaceAll(strings.ReplaceAll(secret, `\`, `\\`), `"`, `\"`)} {
				if strings.Contains(text, form) {
					t.Errorf("the %s holds %q:\n%s", name, form, text)
				}
			}
		}
	}
}

// Scenario: a value with spaces around it, which a hook strips before it prints it. The stripped form is hidden too, as Core
// hides it.
func TestAStrippedSecretIsHiddenToo(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	sets["spaced"] = map[string]string{"v": " tok3nvalue "}
	t.Cleanup(func() { delete(sets, "spaced") })
	log, transcript, _ := secretRun(t, [][2]string{{"hook_pre_a.star", `
def hook(ctx):
    print("X" + ctx["secrets"]["spaced"]["v"].strip() + "X")
`}}, [][]string{{"spaced"}})
	if !strings.Contains(log, "X[redacted]X") || strings.Contains(log+transcript, "tok3nvalue") {
		t.Errorf("log:\n%s\ntranscript:\n%s\nwant X[redacted]X and no value", log, transcript)
	}
}

// Scenario: a hook chose many sets, each with many fields. ctx["secrets"] holds the sets in order of their names, and each set
// its fields in order of theirs, whatever order Go's maps give.
func TestAStarlarkHookFindsItsSetsAndFieldsInOrder(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	var chosen, names []string
	for i := range 12 {
		id := fmt.Sprintf("set%02d", i)
		fields := map[string]string{}
		for j := range 12 {
			fields[fmt.Sprintf("f%02d", j)] = "4242"
		}
		sets[id] = fields
		chosen, names = append(chosen, id), append(names, fmt.Sprintf("%q", id))
		t.Cleanup(func() { delete(sets, id) })
	}
	log, _, _ := secretRun(t, [][2]string{{"hook_pre_a.star", `
def hook(ctx):
    s = ctx["secrets"]
    print("sets=%r" % list(s.keys()))
    print("fields=%r" % [list(f.keys()) for f in s.values()])
`}}, [][]string{chosen})
	var fields []string
	for j := range 12 {
		fields = append(fields, fmt.Sprintf(`"f%02d"`, j))
	}
	set := "[" + strings.Join(fields, ", ") + "]"
	for _, want := range []string{"sets=[" + strings.Join(names, ", ") + "]",
		"fields=[" + strings.TrimSuffix(strings.Repeat(set+", ", 12), ", ") + "]"} {
		if !strings.Contains(log, want) {
			t.Errorf("log:\n%s\nwant %s", log, want)
		}
	}
}

// The values of a hook's sets are in neither its process's command line nor its environment, which other processes of its account
// can read.
func TestASecretIsInNeitherTheCommandLineNorTheEnvironmentOfItsHook(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	var seen string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		seen, _ = hookProcess("hook_pre_held.star", "cmdline", "environ")
	}))
	defer srv.Close()
	log, _, _ := secretRun(t, [][2]string{{"hook_pre_held.star", `
def hook(ctx):
    http.get("` + srv.URL + `")
    print("token matches=%r" % (ctx["secrets"]["telegram"]["token"] == "` + token + `"))
`}}, [][]string{{"telegram"}})
	if !strings.Contains(log, "token matches=True") {
		t.Fatalf("log:\n%s\nwant the hook to have its set", log)
	}
	if !strings.Contains(seen, "\n--hook\n") || !strings.Contains(seen, "\nPFB_WHEN=pre\n") || strings.Contains(seen, token) {
		t.Errorf("the hook's command line and environment:\n%s\nwant them, without a value", seen)
	}
}

// hookProcess is the files of /proc/<pid> of the process that runs the .star hook script now, each on lines of its own, and what
// each of its descriptors leads to.
func hookProcess(script string, files ...string) (content, descriptors string) {
	paths, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, path := range paths {
		if line, _ := os.ReadFile(path); !strings.Contains(string(line), "\x00--hook\x00") || !strings.HasSuffix(string(line), "/"+script+"\x00") {
			continue
		}
		dir := filepath.Dir(path)
		// Read as the process's own user: root in a container may not look into another user's process.
		read := func(name string, args ...string) string {
			cmd := exec.Command(name, args...)
			if info, err := os.Stat(dir); err == nil && os.Geteuid() == 0 {
				owner := info.Sys().(*syscall.Stat_t)
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: owner.Uid, Gid: owner.Gid}}
			}
			out, _ := cmd.Output()
			return string(out)
		}
		for _, file := range files {
			content += "\n" + strings.ReplaceAll(read("cat", filepath.Join(dir, file)), "\x00", "\n") + "\n"
		}
		descriptors = read("ls", "-l", filepath.Join(dir, "fd"))
		return content, descriptors
	}
	return "no process runs " + script, ""
}
