package update

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

func TestTuneWorkerMemory(t *testing.T) {
	const ram4GiB = 4 * 1024 * 1024 * 1024
	wantLimit := int64(decider.ReloadRAMBudget(ram4GiB))

	for _, tc := range []struct {
		name         string
		env          map[string]string
		ram          uint64
		ramKnown     bool
		wantSetLimit bool
		wantLimit    int64
		wantSetGC    bool
		wantGC       int
	}{
		{
			name:         "default env with known RAM",
			ram:          ram4GiB,
			ramKnown:     true,
			wantSetLimit: true,
			wantLimit:    wantLimit,
			wantSetGC:    true,
			wantGC:       workerGCPercent,
		},
		{
			name:         "operator GOMEMLIMIT preserved",
			env:          map[string]string{"GOMEMLIMIT": "1GiB"},
			ram:          ram4GiB,
			ramKnown:     true,
			wantSetLimit: false,
			wantSetGC:    true,
			wantGC:       workerGCPercent,
		},
		{
			name:         "operator GOGC preserved",
			env:          map[string]string{"GOGC": "100"},
			ram:          ram4GiB,
			ramKnown:     true,
			wantSetLimit: true,
			wantLimit:    wantLimit,
			wantSetGC:    false,
		},
		{
			name:         "both env vars preserved",
			env:          map[string]string{"GOMEMLIMIT": "1GiB", "GOGC": "off"},
			ram:          ram4GiB,
			ramKnown:     true,
			wantSetLimit: false,
			wantSetGC:    false,
		},
		{
			name:         "unknown RAM skips memory limit",
			ram:          0,
			ramKnown:     false,
			wantSetLimit: false,
			wantSetGC:    true,
			wantGC:       workerGCPercent,
		},
		{
			name:         "RAM below headroom skips memory limit",
			ram:          decider.RELOAD_RAM_HEADROOM_BYTES - 1,
			ramKnown:     true,
			wantSetLimit: false,
			wantSetGC:    true,
			wantGC:       workerGCPercent,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotSetLimit, gotSetGC bool
			var gotLimit int64
			var gotGC int
			tuneWorkerMemory(
				func(k string) string { return tc.env[k] },
				func() (uint64, bool) { return tc.ram, tc.ramKnown },
				func(v int64) int64 { gotSetLimit, gotLimit = true, v; return -1 },
				func(v int) int { gotSetGC, gotGC = true, v; return 100 },
			)
			if gotSetLimit != tc.wantSetLimit || (tc.wantSetLimit && gotLimit != tc.wantLimit) {
				t.Errorf("setMemoryLimit called=%v val=%d, want called=%v val=%d", gotSetLimit, gotLimit, tc.wantSetLimit, tc.wantLimit)
			}
			if gotSetGC != tc.wantSetGC || (tc.wantSetGC && gotGC != tc.wantGC) {
				t.Errorf("setGCPercent called=%v val=%d, want called=%v val=%d", gotSetGC, gotGC, tc.wantSetGC, tc.wantGC)
			}
		})
	}
}
