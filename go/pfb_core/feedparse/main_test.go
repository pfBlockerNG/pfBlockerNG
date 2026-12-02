package feedparse

import (
	"os"
	"testing"
)

// The test binary stands in for pfb-core as the child that runs a Starlark list script (RunStarPreScript).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == StarChild {
		os.Exit(StarChildMain(os.Args[2:], os.Stderr))
	}
	os.Exit(m.Run())
}
