package dns

import (
	"strings"
	"testing"
)

// #4303: the log dir has no built-in default since pfB-DNS moved into Core, so an empty --log-dir is a usage error, as an
// empty path flag of the others is, never logs written relative to the working directory.
func TestConfigRejectsAnEmptyLogDir(t *testing.T) {
	cfg, err := parse(t, "--log-dir", "")
	if err == nil || !strings.Contains(err.Error(), "--log-dir must not be empty") {
		t.Fatalf("parse(--log-dir \"\") = %+v, %v; want the error --log-dir must not be empty", cfg, err)
	}
}
