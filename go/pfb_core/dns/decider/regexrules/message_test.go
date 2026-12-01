package regexrules

import (
	"strings"
	"testing"
)

// A refusal quotes the pattern as the admin wrote it: the (?i) flag Compile adds is no part of it.
func TestARefusalQuotesThePatternWithoutTheAddedFlag(t *testing.T) {
	_, err := Compile("(unclosed", false)
	if err == nil || strings.Contains(err.Error(), "(?i)") || !strings.Contains(err.Error(), "`(unclosed`") {
		t.Fatalf("Compile((unclosed) = %v; want RE2's reason quoting `(unclosed`, without (?i)", err)
	}
}
