package decider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// Pin: a punycode label that decodes to a lone surrogate (here U+D800 after a confusable "аpple") is still blocked as a
// Homoglyph and its dnsbl.log row is written: the decoded text holds U+FFFD, which UTF-8 can carry, so the row is never
// refused by the log writer and nothing reaches py_error.log.
func TestAConfusableLabelThatDecodesToALoneSurrogateIsBlockedAndLoggedWithUFFFD(t *testing.T) {
	dir := modIniDir(t, "[MAIN]\npython_enable = true\npython_blocking = true\nidn_mode = confusable\ndnsbl_ipv4 = 10.10.10.1\ndnsbl_ipv6 = fd00::1\n")
	if err := os.WriteFile(filepath.Join(dir, "pfb_py_sources.json"), []byte(`{"version":1,"config":{},"feeds":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := boot(dir, testLogDir)
	if err != nil {
		t.Fatal(err)
	}
	stopModule(t, m)
	var rows []string
	m.logSink = func(name, line string) {
		if name == dnsblLogName {
			rows = append(rows, line)
		}
	}
	out := captureLog(t)
	const name = "xn--pple-43d26463a.com."
	query := queryWire(t, name, dnswire.RD)
	reply := parse(t, newFrontend(m).Resolve(query, testClient, answering(replyTo(t, query, 0)).forward, "UDP", "", ""))
	if reply.Rcode() != RCODE_NOERROR || len(reply.Answers) != 1 {
		t.Fatalf("(rcode, answers) = (%d, %d), want the module's one blocking answer", reply.Rcode(), len(reply.Answers))
	}
	if len(rows) != 1 {
		t.Fatalf("dnsbl.log rows = %q, want one", rows)
	}
	row := rows[0]
	if !utf8.ValidString(row) || !strings.Contains(row, "�") || !strings.Contains(row, "Homoglyph") {
		t.Errorf("row = %+q, want valid UTF-8 naming the Homoglyph feed, with U+FFFD for the surrogate", row)
	}
	if err := rowEncodeError(row); err != nil {
		t.Errorf("rowEncodeError(row) = %v, want nil: the writer would refuse the row", err)
	}
	if rows := drainPyError(); rows != "" {
		t.Errorf("py_error.log = %q, want nothing", rows)
	}
	if lines := logLines(out); len(lines) != 0 {
		t.Errorf("log = %q, want nothing", lines)
	}
}
