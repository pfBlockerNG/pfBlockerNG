package decider

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Scenario (#4980): with RowsOnly each row goes to Rows alone, from the module and from the reply log: no writer runs and no file is made.
func TestRowsOnlyWritesNoFile(t *testing.T) {
	for name, opts := range map[string]Options{"module": {StatsDir: t.TempDir()}, "reply log": {NoModule: true, ReplyLog: true}} {
		t.Run(name, func(t *testing.T) {
			var handed [][]string
			opts.LogDir, opts.RowsOnly = t.TempDir(), true
			opts.Rows = func(_ string, columns []string) { handed = append(handed, columns) }
			f := openOK(t, opts)
			m := f.module
			if m == nil {
				m = f.replyLog
			}
			if m.logs != nil {
				t.Error("a log writer runs")
			}
			for _, log := range []string{dnsblLogName, dnsReplyLogName} {
				m.logRow(log, []string{"a row of " + log})
			}
			if want := [][]string{{"a row of " + dnsblLogName}, {"a row of " + dnsReplyLogName}}; !slices.EqualFunc(handed, want, slices.Equal) {
				t.Errorf("handed on %q, want %q", handed, want)
			}
			f.Close()
			if m.logRow(dnsblLogName, []string{"late"}); len(handed) != 2 {
				t.Errorf("a closed decider handed on %q", handed[2:])
			}
			for _, log := range []string{dnsblLogName, dnsReplyLogName} {
				if _, err := os.Stat(filepath.Join(opts.LogDir, log)); err == nil {
					t.Errorf("%s is written", log)
				}
			}
		})
	}
}
