package dns

import (
	"slices"
	"strings"
	"testing"
)

// Scenario (#4303): the settings Core reads after a SettingsChanged serve no DNS, so the gateway stops and logs the stop. A
// restart never logs it.
func TestAGatewayStoppedForSettingsThatServeNoDNSLogsTheStopAndARestartDoesNot(t *testing.T) {
	r := newApplyRig(t)
	r.g.ApplyGeneration(testConfig("127.0.0.1:5308"), 1)
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })
	r.g.ApplyGeneration(testConfig("127.0.0.1:5309"), 2)
	within(t, "the restart's boot", func() bool { return strings.Count(strings.Join(r.seen(), ","), "booted") == 2 })
	within(t, "generation 2 applied", func() bool { return appliedOf(t, r.g) == 2 })
	if strings.Contains(r.logs.text(), "stopped: pfB-DNS serves nothing") {
		t.Fatalf("a restart logged the stop:\n%s", r.logs.text())
	}

	r.g.ApplyGeneration(nil, 3)

	within(t, "generation 3 applied", func() bool { return appliedOf(t, r.g) == 3 })
	within(t, "the stop logged", r.logged("stopped: pfB-DNS serves nothing"))
}
