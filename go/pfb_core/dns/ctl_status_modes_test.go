package dns

import "testing"

// The applied status says whether pfB-DNS serves without its DNSBL module and logs the replies it relays (#4303): Core
// configures both from its settings, so a caller that changed them waits for the status, not for a command line.
func TestStatusReportsTheModuleAndReplyLoggingAsApplied(t *testing.T) {
	for _, tc := range []struct {
		name               string
		noModule, replyLog bool
	}{
		{"module on", false, false},
		{"no module, reply logging", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, logs, sock := ctlConfig(t)
			cfg.noModule, cfg.replyLog = tc.noModule, tc.replyLog
			srv, err := startBound(cfg, logs.logf)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.shutdown()
			got := statusObject(t, sock)
			if got["no_module"] != tc.noModule || got["reply_log"] != tc.replyLog {
				t.Fatalf("no_module %v, reply_log %v; want %v, %v", got["no_module"], got["reply_log"], tc.noModule, tc.replyLog)
			}
		})
	}
}
