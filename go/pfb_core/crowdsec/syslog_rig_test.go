package crowdsec

import (
	"bytes"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// syslogRig is a syslogd of the test's own with the bouncer's log on it.
type syslogRig struct {
	t        *testing.T
	conn     *net.UnixConn
	fallback *bytes.Buffer // Core's own log
	dial     func() (*syslog.Writer, error)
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
	return &syslogRig{t: t, conn: conn, fallback: &bytes.Buffer{}, dial: func() (*syslog.Writer, error) {
		return syslog.Dial("unixgram", path, syslog.LOG_DAEMON|syslog.LOG_INFO, "pfb_crowdsec")
	}}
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
	return start(cfg, r.fallback, r.dial, tables)
}

func (r *syslogRig) refused(err error, key string) { Refused(err, key, r.fallback, r.dial) }

// harness is newHarness with the daemon, and an AppSec client, logging to the rig.
func (r *syslogRig) harness(replies ...lapiReply) (*harness, *appSecClient) {
	r.t.Helper()
	h := newHarness(r.t, replies...)
	log := newLogger(r.fallback, levelDebug)
	log.toSyslog(r.dial)
	log.setSecret(h.cfg.APIKey)
	h.d.log = log
	return h, newAppSecClient("http://127.0.0.1:1/", h.cfg.APIKey, time.Second, "passthrough", log)
}
