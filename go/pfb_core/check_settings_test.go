package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// checkSettingsReport is what --check-settings prints on stdout.
type checkSettingsReport struct {
	FieldErrors []struct {
		Field   string `json:"field"`
		Message string `json:"message"`
		coded
	} `json:"fieldErrors"`
	Faults     []string          `json:"faults"`
	FaultCodes []coded           `json:"faultCodes"`
	Sets       []json.RawMessage `json:"sets"`
	CrowdSec   *bool             `json:"crowdsecUnchanged"`
}

// coded is the code and the params each field error and each fault answers (#5120).
type coded struct {
	Code   string         `json:"code"`
	Params map[string]any `json:"params"`
}

// runCheckSettings runs pfb-core with args and doc on stdin, and answers its exit status, stdout and stderr. Its context is
// already cancelled, so a run that wrongly falls through to the daemon stops at once instead of serving.
func runCheckSettings(t *testing.T, args []string, doc string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	in, err := os.CreateTemp(dir, "stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if _, err := in.WriteString(doc); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(dir, "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	savedIn, savedOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = in, out
	defer func() { os.Stdin, os.Stdout = savedIn, savedOut }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var stderr bytes.Buffer
	code := run(ctx, args, &stderr)
	stdout, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, string(stdout), stderr.String()
}

// report reads --check-settings' stdout, which must be exactly one JSON object whose four lists are never null, with a code for every
// field error and fault.
func report(t *testing.T, stdout string) checkSettingsReport {
	t.Helper()
	var r checkSettingsReport
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil || r.FieldErrors == nil || r.Faults == nil || r.FaultCodes == nil || r.Sets == nil {
		t.Fatalf("stdout is not the report (%v): %q", err, stdout)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		t.Fatalf("stdout holds more than the report: %q", stdout)
	}
	for _, f := range r.FieldErrors {
		if f.Code == "" {
			t.Errorf("the field error of %s has no code: %s", f.Field, stdout)
		}
	}
	if len(r.FaultCodes) != len(r.Faults) || slices.ContainsFunc(r.FaultCodes, func(c coded) bool { return c.Code == "" }) {
		t.Errorf("faultCodes %v, want a code for each of the faults %q", r.FaultCodes, r.Faults)
	}
	return r
}

// #4548: a candidate settings document Core would load passes: exit 0 and an empty report. That includes what a load takes
// and a write would not: read-only projections, legacy tokens, retired fields, null for a default, and a name the load cleans.
func TestCheckSettingsAcceptsADocumentCoreWouldLoad(t *testing.T) {
	for _, doc := range []string{
		`{}`,
		"{} \n",
		`{"dns":null}`,
		`{"dns":{"decisionCacheMax":null}}`,
		`{"dns":{"decisionCacheMax":7000},"ingest":{"skipFeedLimit":3},"policy/dnsbl":{"logging":"enabled"}}`,
		`{"ingest":{"sinkholeV4":"10.10.10.1"}}`,
		`{"extras":{"maxmindCsvDisabled":true}}`,
		`{"feeds/ipv4":{"feeds":[` + feedJSON("a_b", `"state":"hold","url":"https://a.example/l"`) + `],"groups":[{"name":"a","entries":[` +
			entryJSON("a_b") + `]}]}}`,
		`{"feeds/ipv4":{"groups":[{"name":"a-b"}]}}`, // a group without an action needs no set
		`{"dns":{"noAaaa":true,"noAaaaList":[{"domain":"*.example.com"}]}}`,
	} {
		code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, doc)
		if code != 0 || stdout != `{"fieldErrors":[],"faults":[],"faultCodes":[],"sets":[]}`+"\n" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 0 and the empty report", doc, code, stdout, stderr)
		}
	}
}

// #4548: a document Core would refuse exits 1, and the report names every setting at fault, not just the first: the
// projections in schema order, each one's fields by name, then each projection Core does not know.
func TestCheckSettingsNamesEverySettingAtFault(t *testing.T) {
	for _, tc := range []struct {
		doc  string
		want []string
	}{
		{`{"nosuch":{},"ingest":{"skipFeedLimit":7},"dns":{"decisionCacheMax":1.5,"nosuch":1}}`,
			[]string{"dns.decisionCacheMax", "dns.nosuch", "ingest.skipFeedLimit", "nosuch"}},
		// policy/ip comes before feeds/geoip in the schema, after it by name
		{`{"feeds/geoip":{"nosuch":1},"policy/ip":{"nosuch":1}}`, []string{"policy/ip.nosuch", "feeds/geoip.nosuch"}},
		{`{"zz":{},"aa":{}}`, []string{"aa", "zz"}},
	} {
		code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, tc.doc)
		if code != 1 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 1", tc.doc, code, stdout, stderr)
			continue
		}
		var fields []string
		for _, f := range report(t, stdout).FieldErrors {
			fields = append(fields, f.Field)
			if want := "no such projection"; !strings.Contains(f.Field, ".") && f.Message != want {
				t.Errorf("%s: the unknown projection %s says %q, want %q", tc.doc, f.Field, f.Message, want)
			} else if f.Message == "" {
				t.Errorf("%s: field error %s has no message", tc.doc, f.Field)
			}
		}
		if !slices.Equal(fields, tc.want) {
			t.Errorf("%s: field errors %q, want %q", tc.doc, fields, tc.want)
		}
	}
}

// #4548: the check is the one Core runs when it reads its settings, not a second validator: for a document Core refuses to
// load, its first field error is the one the load reports.
func TestCheckSettingsRefusesWhatCoreRefusesToLoad(t *testing.T) {
	for _, projections := range []string{
		`{"dns":{"decisionCacheMax":1.5}}`,
		`{"dns":{"idnMode":"all"}}`,
		`{"ingest":{"proxyUrl":"ftp://x"}}`,
		`{"feeds/ipv4":{"groups":[{"name":"a","action":"nosuch"}]}}`,
		`{"feeds/ipv4":{"groups":[{"name":"a"},{"name":"a"}]}}`,
		`{"ingest":{"proxyUrl":"ftp://x"},"dns":{"idnMode":"all","decisionCacheMax":1.5}}`, // the first of several
		`{"nosuch":{},"dns":{"decisionCacheMax":1.5}}`,                                     // a field before an unknown projection
	} {
		code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, projections)
		if code != 1 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 1", projections, code, stdout, stderr)
			continue
		}
		errs := report(t, stdout).FieldErrors
		if len(errs) == 0 {
			t.Errorf("%s: exit 1 with no field error", projections)
			continue
		}
		first := errs[0]

		dir := t.TempDir()
		var values map[string]json.RawMessage
		if err := json.Unmarshal([]byte(projections), &values); err != nil {
			t.Fatal(err)
		}
		stored := map[string]any{"format": 1, "revision": 1, "projections": map[string]any{}}
		for id, v := range values {
			stored["projections"].(map[string]any)[id] = map[string]any{"values": v}
		}
		raw, _ := json.Marshal(stored)
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := settings.Open(dir, settings.Production())
		if want := "the stored settings are not valid: " + first.Field + ": " + first.Message; err == nil || err.Error() != want {
			t.Errorf("%s: the load says %v, want %q", projections, err, want)
		}
	}
}

// #4548: a value Core's load leaves out (a group name that strips to nothing) does not refuse the document, as the load
// does not, but the report says what is left out.
// The faults are reported whatever the verdict.
func TestCheckSettingsReportsWhatTheLoadLeavesOut(t *testing.T) {
	for _, tc := range []struct {
		doc    string
		code   int
		errors int
	}{
		{`{"feeds/ipv4":{"groups":[{"name":"!!!"}]}}`, 0, 0},
		{`{"feeds/ipv4":{"groups":[{"name":"!!!"}]},"dns":{"decisionCacheMax":1.5}}`, 1, 1},
	} {
		code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, tc.doc)
		if code != tc.code {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want %d", tc.doc, code, stdout, stderr, tc.code)
			continue
		}
		r := report(t, stdout)
		if len(r.FieldErrors) != tc.errors || len(r.Faults) != 1 ||
			!strings.HasPrefix(r.Faults[0], `feeds/ipv4: the name "!!!" is left out: nothing is left`) {
			t.Errorf("%s: report %+v, want %d field errors and the one fault naming the projection, \"!!!\" and why",
				tc.doc, r, tc.errors)
		}
	}
}

// GIVEN a group and a feed of one name, once a load has cleaned the group's THEN the group stays.
func TestCheckSettingsKeepsAGroupBesideAFeedOfItsName(t *testing.T) {
	doc := `{"feeds/ipv4":{"feeds":[` + feedJSON("ab", `"url":"https://a.example/l"`) + `],` +
		`"groups":[{"name":"a b","action":"Deny_Both","listClass":"deny","entries":[` + entryJSON("ab") + `]}]}}`
	code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, doc)
	if r := report(t, stdout); code != 0 || len(r.Faults) != 0 || len(r.Sets) != 1 {
		t.Errorf("exit %d, stdout %s, stderr %q; want 0, no fault and the group's set", code, stdout, stderr)
	}
}

// #4548: a dry run touches nothing: it takes no state directory, socket or other mode's flag (a usage error, 2, before
// anything is made), and a check writes no file.
func TestCheckSettingsChangesNothing(t *testing.T) {
	state := t.TempDir()
	backend := filepath.Join(t.TempDir(), "backend")
	if err := os.WriteFile(backend, []byte("#!/bin/sh\ntouch "+filepath.Join(state, "backend-ran")+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--check-settings", "extra"},
		{"--check-settings", "--state-dir", state},
		{"--check-settings", "--socket", filepath.Join(state, "api.sock"), "--state-dir", state},
		{"--check-settings", "--settings-backend-cmd", backend},
		{"--check-settings", "--check-regex"},
	} {
		code, stdout, stderr := runCheckSettings(t, args, `{}`)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "--check-settings") {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q; want 2 and the usage", args, code, stdout, stderr)
		}
	}

	cwd := t.TempDir()
	t.Chdir(cwd)
	for _, doc := range []string{`{"dns":{"decisionCacheMax":7000}}`, `{"dns":{"decisionCacheMax":1.5}}`} {
		if code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, doc); code != 0 && code != 1 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 0 or 1", doc, code, stdout, stderr)
		}
	}
	for _, dir := range []string{state, cwd} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("%s holds %v (%v), want nothing", dir, entries, err)
		}
	}
}

// #4548: input that is not a settings document (an object of projections, each an object of fields) is no verdict on a
// configuration: exit 2, nothing on stdout.
func TestCheckSettingsRefusesInputThatIsNoSettingsDocument(t *testing.T) {
	for _, doc := range []string{``, `not json`, `null`, `[]`, `{"dns":[]}`, `{"dns":{}} {}`} {
		code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, doc)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "settings document") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want 2 and the reason", doc, code, stdout, stderr)
		}
	}
}

// stopAfter yields doc, then fails the test on any further read: a caller may hold its end of the pipe open until the verdict.
type stopAfter struct {
	t   *testing.T
	doc *strings.Reader
}

func (r stopAfter) Read(p []byte) (int, error) {
	if r.doc.Len() == 0 {
		r.t.Errorf("read on after the document %q was refused", "[]")
		return 0, io.EOF
	}
	return r.doc.Read(p)
}

// #4548: input that is not a settings document is refused once read, without waiting for more input.
func TestCheckSettingsRefusesWithoutReadingPastTheRefusedDocument(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := checkSettingsDocument(stopAfter{t, strings.NewReader(`[]`)}, "", "", &stdout, &stderr); code != 2 || stdout.Len() != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q; want 2 and nothing on stdout", code, stdout.String(), stderr.String())
	}
}

// TestCheckSettingsChild is pfb-core --check-settings as the real binary runs it (main owns the signals) when the parent test
// re-executes the test binary with PFB_CHECK_SETTINGS_CHILD set; otherwise it does nothing.
func TestCheckSettingsChild(t *testing.T) {
	if os.Getenv("PFB_CHECK_SETTINGS_CHILD") == "" {
		return
	}
	ownSignals = true
	os.Exit(run(t.Context(), []string{"--check-settings"}, os.Stderr))
}

// #4548: a report nobody reads (stdout a pipe whose reader is gone) is the documented exit 2 with its reason, not a death by
// SIGPIPE.
func TestCheckSettingsAnswersTwoWhenItsReportCannotBeWritten(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCheckSettingsChild$")
	cmd.Env = append(os.Environ(), "PFB_CHECK_SETTINGS_CHILD=1")
	cmd.Stdin = strings.NewReader(`{}`)
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(stderr.String(), "cannot write the report") {
		t.Errorf("the check ended with %v (%v), stderr %q; want exit 2 and the reason", err, cmd.ProcessState, stderr.String())
	}
}

// failAfter yields doc, then fails every further read with err.
type failAfter struct {
	doc *strings.Reader
	err error
}

func (r failAfter) Read(p []byte) (int, error) {
	if r.doc.Len() == 0 {
		return 0, r.err
	}
	return r.doc.Read(p)
}

// #4548: stdin that fails after the document is no verdict either (exit 2), and the reason is the failure, not data the
// document does not have.
func TestCheckSettingsReportsAFailedReadAfterTheDocumentAsSuch(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := checkSettingsDocument(failAfter{strings.NewReader(`{}`), errors.New("input/output error")}, "", "", &stdout, &stderr)
	if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "input/output error") ||
		strings.Contains(stderr.String(), "data after the document") {
		t.Errorf("exit %d, stdout %q, stderr %q; want 2 and the read's failure as the reason", code, stdout.String(), stderr.String())
	}
}
