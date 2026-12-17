package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// startLinked runs Core on its end of a link (#4303: the Outpost's child, with no API socket), with one --allow-uid per
// given uid (none: no flag), and returns the Outpost's end.
func startLinked(t *testing.T, allowUIDs ...uint32) (*net.UnixConn, <-chan int, *syncBuffer) {
	t.Helper()
	outpost, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Dup(int(core.Fd())) // Core owns fd alone: the *os.File's finalizer must not close it under Core
	_ = core.Close()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var stderr syncBuffer
	code := make(chan int, 1)
	args := []string{"--link-fd", strconv.Itoa(fd), "--state-dir", filepath.Join(dir, "state")}
	for _, uid := range allowUIDs {
		args = append(args, "--allow-uid", strconv.FormatUint(uint64(uid), 10))
	}
	go func() { code <- run(context.Background(), args, &stderr) }()
	waitFor(t, func() bool { return strings.Contains(stderr.String(), "serving API v1 on the Outpost's link") })
	return outpost, code, &stderr
}

func callAs(t *testing.T, outpost *net.UnixConn, uid uint32) (int, []byte) {
	t.Helper()
	client := &http.Client{Timeout: watchdog, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext:       func(context.Context, string, string) (net.Conn, error) { return link.Dial(outpost, uid) },
	}}
	resp, err := client.Post("http://pfb-core/v1/GetVersion", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

// exitCode waits for run's exit code: a Core that does not stop when the link closes fails within the watchdog.
func exitCode(t *testing.T, code <-chan int) int {
	t.Helper()
	select {
	case c := <-code:
		return c
	case <-time.After(watchdog):
		t.Fatalf("STUCK: Core did not stop within the %v watchdog after the link closed", watchdog)
		return -1
	}
}

func TestCoreOnTheLinkAdmitsByTheUIDTheOutpostHandedOver(t *testing.T) {
	outpost, code, stderr := startLinked(t, 4242)
	if status, body := callAs(t, outpost, 4242); status != http.StatusOK || !bytes.Contains(body, []byte(`"apiVersion":"v1"`)) {
		t.Errorf("GetVersion as the allowed uid = %d %s", status, body)
	}
	if status, body := callAs(t, outpost, 1); status != http.StatusUnauthorized {
		t.Errorf("GetVersion as another uid = %d %s, want 401", status, body)
	}
	_ = outpost.Close()
	if c := exitCode(t, code); c != 0 {
		t.Errorf("run = %d after the link closed, want 0; stderr:\n%s", c, stderr.String())
	}
}

func TestCoreAdmitsEveryUIDGivenByARepeatedAllowUID(t *testing.T) {
	// Given two --allow-uid flags (#4785: Andaru's engine and its Outpost), each uid is admitted with the same rights
	outpost, code, stderr := startLinked(t, 4242, 4343)
	for _, uid := range []uint32{4242, 4343} {
		if status, body := callAs(t, outpost, uid); status != http.StatusOK || !bytes.Contains(body, []byte(`"apiVersion":"v1"`)) {
			t.Errorf("GetVersion as admitted uid %d = %d %s, want 200", uid, status, body)
		}
	}
	// A uid in neither flag is refused, and the log names every admitted uid
	if status, body := callAs(t, outpost, 1); status != http.StatusUnauthorized {
		t.Errorf("GetVersion as uid 1 = %d %s, want 401", status, body)
	}
	_ = outpost.Close()
	if c := exitCode(t, code); c != 0 {
		t.Errorf("run = %d after the link closed, want 0; stderr:\n%s", c, stderr.String())
	}
	for _, line := range []string{"serving API v1 on the Outpost's link for uids [4242 4343]",
		"refused a caller of uid 1: it is not one of the privileged uids [4242 4343]"} {
		if !strings.Contains(stderr.String(), line) {
			t.Errorf("stderr lacks %q:\n%s", line, stderr.String())
		}
	}
}

func TestCoreWithoutAllowUIDAdmitsRootOnly(t *testing.T) {
	// Given no --allow-uid, uid 0 alone is admitted, as on pfSense
	outpost, code, stderr := startLinked(t)
	if status, body := callAs(t, outpost, 0); status != http.StatusOK {
		t.Errorf("GetVersion as uid 0 = %d %s, want 200", status, body)
	}
	if status, body := callAs(t, outpost, 1); status != http.StatusUnauthorized {
		t.Errorf("GetVersion as uid 1 = %d %s, want 401", status, body)
	}
	_ = outpost.Close()
	if c := exitCode(t, code); c != 0 {
		t.Errorf("run = %d after the link closed, want 0; stderr:\n%s", c, stderr.String())
	}
}

func TestCoreStopsWhenTheOutpostGoesAway(t *testing.T) {
	outpost, code, stderr := startLinked(t, uint32(os.Getuid()))
	_ = outpost.Close()
	if c := exitCode(t, code); c != 0 {
		t.Errorf("run = %d after the link's EOF, want 0 (a stop, like TERM); stderr:\n%s", c, stderr.String())
	}
	if !strings.Contains(stderr.String(), "stopped") {
		t.Errorf("no orderly stop logged: %q", stderr.String())
	}
}

func TestCoreTakesEitherTheSocketOrTheLink(t *testing.T) {
	var stderr bytes.Buffer
	if c := run(context.Background(), []string{"--socket", "/x/api.sock", "--link-fd", "3", "--state-dir", t.TempDir()}, &stderr); c != 2 {
		t.Errorf("run with both = %d, want 2", c)
	}
	if !strings.Contains(stderr.String(), "--link-fd") {
		t.Errorf("stderr does not name --link-fd: %q", stderr.String())
	}
}

func TestCoreRefusesALinkFDThatIsNotASocket(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "notasocket")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	var stderr syncBuffer
	state := filepath.Join(t.TempDir(), "state")
	if c := run(context.Background(), []string{"--link-fd", strconv.Itoa(fd), "--state-dir", state}, &stderr); c != 1 {
		t.Errorf("run on a file = %d, want 1", c)
	}
	if !strings.Contains(stderr.String(), "cannot use the Outpost's link") {
		t.Errorf("stderr does not say the link is unusable: %q", stderr.String())
	}
}
