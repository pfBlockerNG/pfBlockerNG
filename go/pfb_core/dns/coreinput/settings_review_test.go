package coreinput

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// A string value with a line break would end its ini line and start another: it is refused.
func TestSettingsIniRefusesALineBreakInAString(t *testing.T) {
	for _, field := range []string{"idnMode", "pslFeedPrivatePolicy", "pslFeedIcannPolicy"} {
		dns, policy := coretest.Settings()
		dns[field] = "honor\npython_enable = off"
		if text, err := SettingsIni(dns, policy); err == nil {
			t.Errorf("%s: SettingsIni = %q, want an error", field, text)
		}
	}
}
