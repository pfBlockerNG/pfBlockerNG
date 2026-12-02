package feedstage

import (
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// The test binary stands in for pfb-core as the child that runs a Starlark list script (feedparse.RunStarPreScript).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == feedparse.StarChild {
		os.Exit(feedparse.StarChildMain(os.Args[2:], os.Stderr))
	}
	os.Exit(m.Run())
}
