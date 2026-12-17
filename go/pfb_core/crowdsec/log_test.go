package crowdsec

import (
	"log/slog"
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
	var level slog.LevelVar
	b, err := start(Config{APIURL: newStubLAPI(t).srv.URL + "/", APIKey: testKey, LogLevel: "warning"}, slog.DiscardHandler, &level, newFakeTables(), nil)
	if err != nil {
		t.Fatal(err)
	}
	b.Stop()
	if level.Level() != slog.LevelWarn {
		t.Errorf("the log's level = %v, want the Config's warning", level.Level())
	}
}
