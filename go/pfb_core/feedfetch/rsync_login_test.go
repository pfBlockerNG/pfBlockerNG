//go:build unix

package feedfetch_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #5865: an RSync feed's user and password reach the rsync daemon, and nothing else.

// rsyncDaemon serves <module>/list.txt ("192.0.2.1\n") from a real rsync daemon on loopback: the module feeds needs a login of secrets
// ("user:password" lines), the module open none, and motd is what the daemon says to every client. The test accepts each connection
// and hands it to an rsync of its own, as inetd does, so no port is chosen twice. bin runs the client on the daemon's port, which
// host::module cannot name; from yields the client address of each connection.
func rsyncDaemon(t *testing.T, secrets, motd string) (bin string, from <-chan string) {
	t.Helper()
	rsync, err := exec.LookPath("rsync")
	if err != nil {
		t.Skip("rsync is not installed: no daemon to sign in to")
	}
	dir := t.TempDir()
	conf := fmt.Sprintf("use chroot = no\nmotd file = %[1]s/motd\nlog file = %[1]s/log\n"+
		"[feeds]\npath = %[1]s\nauth users = *\nsecrets file = %[1]s/secrets\n[open]\npath = %[1]s\n", dir)
	if os.Geteuid() == 0 {
		conf = "uid = 0\ngid = 0\n" + conf // not nobody, who cannot read the test's folder
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"list.txt": "192.0.2.1\n", "secrets": secrets, "motd": motd, "conf": conf,
		"client": fmt.Sprintf("#!/bin/sh\nexec '%s' --port=%d \"$@\"\n", rsync, ln.Addr().(*net.TCPAddr).Port)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	clients, done := make(chan string, 64), make(chan struct{}) // more than a test connects
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
			clients <- host
			socket, err := conn.(*net.TCPConn).File()
			conn.Close()
			if err != nil {
				t.Errorf("the daemon's socket: %v", err)
				continue
			}
			daemon := exec.Command(rsync, "--daemon", "--config="+filepath.Join(dir, "conf"))
			daemon.Stdin, daemon.Stdout = socket, socket
			daemon.Run() // a refused login ends it with an error; the client's outcome is what counts
			socket.Close()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return filepath.Join(dir, "client"), clients
}

func TestAnRsyncFeedSignsInToARealDaemon(t *testing.T) {
	bin, _ := rsyncDaemon(t, "bob:s3cret pw\na@b:at\nc[d:bracket\n-x:-dash\nü:pä:ss/w@rd\n", "")
	for _, c := range []struct {
		name, module, user, password string
		ok                           bool
	}{
		{"right password", "feeds", "bob", "s3cret pw", true},
		{"wrong password", "feeds", "bob", "other", false},
		{"no password", "feeds", "bob", "", false},
		{"no login", "feeds", "", "", false},
		{"a module without a login, none given", "open", "", "", true},
		{"a module without a login, one given", "open", "bob", "s3cret pw", true},
		{"an @ in the user", "feeds", "a@b", "at", true},
		{"a [ in the user", "feeds", "c[d", "bracket", true},
		{"a leading - in both", "feeds", "-x", "-dash", true},
		{"other characters in the password", "feeds", "ü", "pä:ss/w@rd", true},
	} {
		for form, url := range map[string]string{"url": "rsync://feed.example/" + c.module + "/list.txt", "module": "feed.example::" + c.module + "/list.txt"} {
			t.Run(c.name+"/"+form, func(t *testing.T) {
				f, feed := quickFetcher(t)
				f.RsyncBin = bin
				res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: url, Rsync: true, Username: c.user, Password: c.password, Timeout: 30 * time.Second})
				if res.OK != c.ok || c.ok && published(t, feed) != "192.0.2.1\n" {
					t.Fatalf("%s as %q: %+v, published %q, want success %t", url, c.user, res, published(t, feed), c.ok)
				}
				if !c.ok && !strings.Contains(res.Reason, "auth failed on module feeds") {
					t.Errorf("reason %q, want the daemon's refusal", res.Reason)
				}
			})
		}
	}
}

// A daemon can send anything back, also the password the feed holds.
func TestAPasswordTheServerSendsBackIsNotInTheReason(t *testing.T) {
	for name, password := range map[string]string{"ascii": "hunter2-hunter2", "as rsync escapes it": "pä\\#101ss\x01word"} {
		t.Run(name, func(t *testing.T) {
			bin, _ := rsyncDaemon(t, "bob:right\n", "your password is "+password+"\n")
			f, feed := quickFetcher(t)
			f.RsyncBin = bin
			req := feedfetch.Request{URL: "rsync://feed.example/feeds/list.txt", Rsync: true, Username: "bob", Timeout: 30 * time.Second}
			if res := f.Ingest(context.Background(), feed, req); !strings.Contains(res.Reason, "your password is") {
				t.Fatalf("before-state: the reason quotes what the daemon says, got %+v", res)
			}
			req.Password = password
			res := f.Ingest(context.Background(), feed, req)
			if res.OK || !strings.HasPrefix(res.Reason, "rsync exit 5") || strings.Contains(res.Reason, "your password") {
				t.Fatalf("%+v, want exit 5 without what the daemon said", res)
			}
		})
	}
}

// recordingRsync is a stand-in that records its arguments, its standard input and the login of its environment, prints say, and
// exits with exit; it writes "r\n" to its destination first.
func recordingRsync(t *testing.T, say string, exit int) (bin string, recorded func(name string) string) {
	t.Helper()
	dir := t.TempDir()
	bin = filepath.Join(dir, "rsync")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" >'%[1]s/args'
cat >'%[1]s/stdin'
printf '%%s' "${USER}" >'%[1]s/user'
printf '%%s' "${RSYNC_PASSWORD-unset}" >'%[1]s/env'
cat '%[1]s/say'
eval "dst=\${$#}"
echo r >"${dst}"
exit %[2]d
`, dir, exit)
	for name, text := range map[string]string{"rsync": script, "say": say} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return bin, func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "<none>"
		}
		return string(b)
	}
}

// The password goes to rsync's standard input alone, the user to its environment: neither is an argument, and no user can change the
// source rsync reads, whose host was vetted and pinned.
func TestAnRsyncLoginIsNoArgument(t *testing.T) {
	t.Setenv("USER", "coreuser")
	t.Setenv("RSYNC_PASSWORD", "ambient")
	for _, c := range []struct {
		name, user, password, wantUser string
		wantArgs                       []string
	}{
		{"none", "", "", "coreuser", []string{"--timeout=5"}},
		{"both", "bob", "s3cret", "bob", []string{"--timeout=5", "--password-file=-"}},
		{"user alone", "bob", "", "bob", []string{"--timeout=5"}},
		{"a user that reads as another host", "127.0.0.9:1/x@evil.example", "s3cret", "127.0.0.9:1/x@evil.example", []string{"--timeout=5", "--password-file=-"}},
	} {
		for url, source := range map[string]string{"rsync://feed.example:8873/m/l": "rsync://127.0.0.1:8873/m/l", "feed.example::m/l": "127.0.0.1::m/l"} {
			t.Run(c.name+"/"+source, func(t *testing.T) {
				bin, recorded := recordingRsync(t, "", 0)
				f, feed := quickFetcher(t)
				f.RsyncBin = bin
				res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: url, Rsync: true, Username: c.user, Password: c.password, Timeout: 30 * time.Second})
				if !res.OK {
					t.Fatalf("%+v", res)
				}
				want := strings.Join(append(c.wantArgs, source, filepath.Join(feed.Dir, "FEED.raw")), "\n") + "\n"
				if got := recorded("args"); got != want {
					t.Errorf("arguments %q, want %q", got, want)
				}
				if got := recorded("stdin"); got != c.password {
					t.Errorf("standard input %q, want the password %q", got, c.password)
				}
				if got := recorded("user"); got != c.wantUser {
					t.Errorf("USER %q, want %q", got, c.wantUser)
				}
				if got := recorded("env"); got != "" { // set and empty: rsync sends no password and asks for none
					t.Errorf("RSYNC_PASSWORD %q, want it empty", got)
				}
			})
		}
	}
}

// Output cut at its limit may end within the password, which no search for the whole password finds.
func TestAPasswordCutByTheOutputLimitIsNotInTheReason(t *testing.T) {
	bin, _ := recordingRsync(t, strings.Repeat("x", 4096-7)+"hunter2-hunter2", 5)
	f, feed := quickFetcher(t)
	f.RsyncBin = bin
	req := feedfetch.Request{URL: "rsync://feed.example/m/l", Rsync: true, Username: "bob", Timeout: 30 * time.Second}
	if res := f.Ingest(context.Background(), feed, req); !strings.HasSuffix(res.Reason, "xhunter2") {
		t.Fatalf("before-state: the output is cut within the password, got %q", res.Reason)
	}
	req.Password = "hunter2-hunter2"
	if res := f.Ingest(context.Background(), feed, req); res.OK || strings.Contains(res.Reason, "hunter") {
		t.Fatalf("the reason holds a part of the password: %q", res.Reason)
	}
}

// A line break ends the password rsync reads and the line the user is sent in; a NUL ends an environment variable.
func TestAnRsyncLoginWithALineBreakIsRefused(t *testing.T) {
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b"} {
		for _, req := range []feedfetch.Request{{Username: bad, Password: "s3cret"}, {Username: "bob", Password: bad}} {
			bin, recorded := recordingRsync(t, "", 0)
			f, feed := quickFetcher(t)
			f.RsyncBin = bin
			req.URL, req.Rsync, req.Timeout = "rsync://feed.example/m/l", true, 30*time.Second
			res := f.Ingest(context.Background(), feed, req)
			if res.Reason != "rsync user or password holds a line break or a NUL" || recorded("args") != "<none>" {
				t.Errorf("login %q %q: %+v, rsync arguments %q, want a refusal before rsync starts", req.Username, req.Password, res, recorded("args"))
			}
		}
	}
}

// The settings keep a login apart from the URL. One left in it would be an argument, and with a password rsync takes such a URL for a
// remote shell's; after ? or # rsync still reads an @ as the end of a user, and a : as the end of the host.
func TestAnRsyncURLWithALoginInItIsNoSource(t *testing.T) {
	for _, filter := range []bool{true, false} {
		for _, url := range []string{"rsync://bob@feed.example/m/l", " rsync://bob:s3cret@feed.example/m/l", "rsync://feed.example?@evil.example/m/l", "rsync://feed.example#@evil.example/m/l",
			"rsync://feed.example?q/m/l", "rsync://feed.example#f/m/l"} {
			bin, recorded := recordingRsync(t, "", 0)
			f, feed := quickFetcher(t)
			f.RsyncBin, f.NoFilter = bin, !filter
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: url, Rsync: true, Timeout: 30 * time.Second})
			if res.OK || recorded("args") != "<none>" {
				t.Errorf("%q, filter %t: %+v, rsync arguments %q, want it refused before rsync starts", url, filter, res, recorded("args"))
			}
		}
	}
}

// rsync reads 511 bytes of a password and drops the rest, so a longer one would never sign in.
func TestAnRsyncPasswordIsHeldToWhatRsyncReads(t *testing.T) {
	longest := strings.Repeat("p", 511)
	bin, _ := rsyncDaemon(t, "bob:"+longest+"\n", "")
	f, feed := quickFetcher(t)
	f.RsyncBin = bin
	req := feedfetch.Request{URL: "rsync://feed.example/feeds/list.txt", Rsync: true, Username: "bob", Password: longest, Timeout: 30 * time.Second}
	if res := f.Ingest(context.Background(), feed, req); !res.OK {
		t.Fatalf("a password of 511 bytes: %+v, want it to sign in", res)
	}
	req.Password += "p"
	stand, recorded := recordingRsync(t, "", 0)
	f.RsyncBin = stand
	if res := f.Ingest(context.Background(), feed, req); res.Reason != "rsync password is longer than 511 bytes" || recorded("args") != "<none>" {
		t.Fatalf("a password of 512 bytes: %+v, rsync arguments %q, want a refusal before rsync starts", res, recorded("args"))
	}
}
