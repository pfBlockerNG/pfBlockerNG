package starscript

import (
	"fmt"
	"os"
	"strconv"
	"testing"
)

// injectedPhysicalMemory names the variable that makes the test binary run Main as the child, on a Request on stdin, with
// the box's physical memory taken to be its value in bytes.
const injectedPhysicalMemory = "STARSCRIPT_TEST_PHYSICAL_MEMORY"

func TestMain(m *testing.M) {
	if v := os.Getenv(injectedPhysicalMemory); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		physicalMemory = func() int64 { return n }
		os.Exit(Main(nil, os.Stdin, os.Stdout, os.Stderr, func(string, []string) (string, bool) { return "", false }))
	}
	os.Exit(m.Run())
}
