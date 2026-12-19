package main

import (
	"runtime/debug"
	"strings"
	"testing"
)

// The tests' Core is a build with a package version, as the packages' are, so what it answers does not depend on how the
// test binary was built.
func init() { packageVersion = "9.8.7.a1" }

// Scenario (#4978): the package's version, as pfSense's export writes it, comes before what the Go build recorded.
func TestTheVersionIsThePackagesElseWhatTheBuildRecorded(t *testing.T) {
	t.Parallel()
	revision := debug.BuildSetting{Key: "vcs.revision", Value: "818be0bb9aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	recorded := &debug.BuildInfo{Main: debug.Module{Version: "v4.0.1"}, Settings: []debug.BuildSetting{revision}}
	for _, tc := range []struct {
		name, pkg string
		info      *debug.BuildInfo
		ok        bool
		want      string
	}{
		{"package over module", "4.0.0.b9_1", recorded, true, "v4.0.0.b9_1"},
		{"package without build info", "4.0.0", nil, false, "v4.0.0"},
		{"module over commit", "", recorded, true, "v4.0.1"},
		{"commit of a development build", "", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: recorded.Settings}, true, "818be0bb9aaa"},
		{"commit without a module version", "", &debug.BuildInfo{Settings: recorded.Settings}, true, "818be0bb9aaa"},
		{"commit of a modified checkout", "", &debug.BuildInfo{Settings: []debug.BuildSetting{revision, {Key: "vcs.modified", Value: "true"}}}, true, "818be0bb9aaa+dirty"},
		{"commit of a clean checkout", "", &debug.BuildInfo{Settings: []debug.BuildSetting{revision, {Key: "vcs.modified", Value: "false"}}}, true, "818be0bb9aaa"},
		{"commit too short", "", &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "818be0b"}}}, true, "v??"},
		{"nothing recorded", "", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, true, "v??"},
		{"no build info", "", nil, false, "v??"},
	} {
		if got := versionOf(tc.pkg, tc.info, tc.ok); got != tc.want {
			t.Errorf("%s: version = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Scenario (#4978): Core says which version it is when it starts, before anything that can fail.
func TestCoreLogsItsVersionWhenItStarts(t *testing.T) {
	t.Parallel()
	var stderr syncBuffer
	if code := run(t.Context(), []string{"--socket", t.TempDir() + "/api.sock", "--state-dir", "/dev/null/state"}, &stderr); code != 1 {
		t.Fatalf("run with an unusable state directory = %d, want 1; stderr:\n%s", code, stderr.String())
	}
	first, _, _ := strings.Cut(stderr.String(), "\n")
	if !strings.HasPrefix(first, "pfb_core: ") || !strings.HasSuffix(first, " version v9.8.7.a1") {
		t.Errorf("the first log line is %q, want Core's version", first)
	}
}
