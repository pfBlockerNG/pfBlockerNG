package unboundacl

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// The test binary doubles as the Outpost's walker for the gateway's end-to-end tests (tests/dns_proxy/test_gateway_e2e.py):
// `--walk <unbound.conf>` prints the acls section the Outpost would send Core for that config, as JSON. Core may not link
// this package (its boundary test), so the walk runs here and Core's gateway is given the section.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "--walk" {
		out, err := json.Marshal(New(os.Args[2], func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }).Section())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(string(out))
		os.Exit(0)
	}
	os.Exit(m.Run())
}
