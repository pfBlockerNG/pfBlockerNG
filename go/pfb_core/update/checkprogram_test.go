package update

import "testing"

// The loop hands the worker its settings program: on pfSense an Outpost job, which is no path; anything else must still be one.
func TestTheLoopTakesAnOutpostJobAsItsSettingsProgram(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		cmd string
		ok  bool
	}{
		{"outpost:settings", true},
		{"/usr/local/pkg/pfblockerng/pfb_core_settings.sh", true},
		{"outpost:", false},
		{"outpost:../x", false},
		{"outpost:Settings", false},
		{"relative.sh", false},
	} {
		if err := (&Loop{SettingsCmd: c.cmd}).validate(); (err == nil) != c.ok {
			t.Errorf("validate(%q) = %v, want ok %v", c.cmd, err, c.ok)
		}
	}
}
