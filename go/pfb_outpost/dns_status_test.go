package main

import (
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

// Scenario (#4459): with Core down, as after a crash or in safe mode, the DNS status page still gets an answer: the Outpost says
// Core is not connected (503, unavailable), where any other method gets no answer at all.
func TestGetDNSStatusWhileCoreIsDownIsAnsweredCoreNotConnected(t *testing.T) {
	o := startWith(t, time.Hour, exitedBefore(t))
	if status, _ := o.post(t, "GetDNSStatus"); status != 200 {
		t.Fatalf("GetDNSStatus with Core running = %d, want Core's own answer (200)", status)
	}
	if err := syscall.Kill(o.corePID(t), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, err := os.Stat(o.pidfile); return errors.Is(err, os.ErrNotExist) })

	status, body := o.post(t, "GetDNSStatus")
	var reply struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &reply); err != nil || status != 503 || reply.Error.Code != "unavailable" ||
		reply.Error.Message != "Core not connected" {
		t.Fatalf("GetDNSStatus with Core down = %d %s, want 503 unavailable \"Core not connected\"", status, body)
	}
}
