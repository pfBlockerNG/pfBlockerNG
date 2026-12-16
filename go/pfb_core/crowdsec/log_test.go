package crowdsec

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestParseLogLevelAcceptsOnlyTheSettingsValues(t *testing.T) {
	want := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warning": slog.LevelWarn, "error": slog.LevelError}
	for text, lvl := range want {
		got, err := parseLogLevel(text)
		if err != nil || got != lvl {
			t.Errorf("parseLogLevel(%q) = %d, %v; want %d, nil", text, got, err, lvl)
		}
	}
	for _, text := range []string{"", "warn", "INFO", "trace", "fatal", " info"} {
		if _, err := parseLogLevel(text); err == nil {
			t.Errorf("parseLogLevel(%q) accepted a value the settings never write", text)
		}
	}
}

// A start sets the log's level to its Config's: the bouncer's log level setting is its own.
func TestAStartSetsTheLogsLevel(t *testing.T) {
	for _, c := range []struct {
		level string
		want  bool // the info line "starting" is logged
	}{{"", true}, {"info", true}, {"warning", false}} {
		r := newSyslogRig(t)
		r.level.Set(slog.LevelError) // an earlier run's
		b, err := r.start(Config{APIURL: newStubLAPI(t).srv.URL + "/", APIKey: testKey, LogLevel: c.level}, newFakeTables())
		if err != nil {
			t.Fatal(err)
		}
		b.Stop()
		if got := strings.Contains(strings.Join(r.since(), "\n"), " starting: "); got != c.want {
			t.Errorf("log level %q: the info line logged = %t, want %t", c.level, got, c.want)
		}
	}
}

func TestAFilteredFieldKeepsAllButTheKey(t *testing.T) {
	var buf bytes.Buffer
	logFiltered(slog.New(textPort(&buf)), testKey, slog.LevelError, "LAPI said: {reply} ({code})", "reply", "bad key "+testKey, "code", "x")
	if want := "level=error msg=LAPI said: bad key [redacted] (x)\n"; buf.String() != want {
		t.Fatalf("output = %q; want %q", buf.String(), want)
	}
}
