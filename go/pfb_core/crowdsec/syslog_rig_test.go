package crowdsec

import (
	"bytes"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/syslogport"
)

// syslogRig is a syslogd of the test's own with the bouncer's log on it.
type syslogRig struct {
	t        *testing.T
	conn     *net.UnixConn
	fallback *bytes.Buffer // Core's own log
	port     slog.Handler
	level    slog.LevelVar
}

func newSyslogRig(t *testing.T) *syslogRig {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfbcs") // short: a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "log")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	r := &syslogRig{t: t, conn: conn, fallback: &bytes.Buffer{}}
	port := syslogport.CrowdSec(&r.level, r.fallback)
	port.Socket = path
	r.port = port
	return r
}

// next is the next datagram syslogd got.
func (r *syslogRig) next() string {
	r.t.Helper()
	_ = r.conn.SetReadDeadline(time.Now().Add(time.Minute)) // salvage watchdog only
	buf := make([]byte, 64<<10)
	n, err := r.conn.Read(buf)
	if err != nil {
		r.t.Fatalf("STUCK/ENVIRONMENT: no datagram within a minute: %v; Core's log: %q", err, r.fallback)
	}
	return string(buf[:n])
}

// start starts a bouncer that logs to the rig.
func (r *syslogRig) start(cfg Config, tables Tables) (*Bouncer, error) {
	return start(cfg, r.port, &r.level, tables, nil)
}

func (r *syslogRig) refused(err error, key string) { Refused(err, key, r.port) }

// harness is newHarness with the daemon, and an AppSec client, logging to the rig.
func (r *syslogRig) harness(replies ...lapiReply) (*harness, *appSecClient) {
	r.t.Helper()
	h := newHarness(r.t, replies...)
	r.level.Set(slog.LevelDebug)
	log := slog.New(r.port)
	h.d.log = log
	cfg := *h.cfg
	cfg.AppSecURL, cfg.AppSecFailureAction = "http://127.0.0.1:1/", "passthrough"
	return h, newSPOAState(&cfg, log).appSec
}
