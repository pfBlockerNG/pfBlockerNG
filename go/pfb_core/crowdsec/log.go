package crowdsec

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

const minRedacted = 8

var logLevels = map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warning": slog.LevelWarn, "error": slog.LevelError}

// parseLogLevel accepts exactly the values the settings page writes.
func parseLogLevel(s string) (slog.Level, error) {
	level, ok := logLevels[s]
	if !ok {
		return 0, fmt.Errorf("log_level %q is not one of debug, info, warning, error", s)
	}
	return level, nil
}

// logFiltered logs a line whose field name may repeat the API key (what the LAPI or AppSec answered, their errors, their URLs, a
// panic): the log port gets that field as text, with the key replaced. Every such line goes through here; pf's errors cannot
// repeat the key, as the Outpost never gets it.
func logFiltered(log *slog.Logger, key string, level slog.Level, msg, name string, value any, args ...any) {
	ctx := context.Background()
	if log.Enabled(ctx, level) {
		log.Log(ctx, level, msg, append(args, name, redact(fmt.Sprint(value), key))...)
	}
}

// commaList is made text only for a line that is logged.
type commaList []string

func (l commaList) String() string { return strings.Join(l, ", ") }

// Redact is redact for Core's own lines about the bouncer.
func Redact(text, secret string) string { return redact(text, secret) }

// redact hides secret in text. A key shorter than minRedacted is left alone: replacing every occurrence of a one- or
// two-letter key would garble the log and spell the key out; the LAPI client drops any reply that echoes the key.
func redact(text, secret string) string {
	if len(secret) < minRedacted {
		return text
	}
	return strings.ReplaceAll(text, secret, "[redacted]")
}
