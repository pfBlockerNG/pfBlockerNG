package feedparse

import (
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/starscript"
)

// The test binary stands in for pfb-core as the child that runs a Starlark list script (RunStarPreScript, starscript.Main).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == starscript.Arg {
		os.Exit(starscript.Main(os.Stdin, os.Stdout, os.Stderr, ResolveListScript))
	}
	os.Exit(m.Run())
}
