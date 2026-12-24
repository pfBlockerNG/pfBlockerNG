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

// rsyncDaemon serves list.txt from a real rsync daemon on loopback, in the module feeds to the logins of secrets ("user:password" lines)
// and in open to anyone. The test accepts each connection and hands it to an rsync, as inetd does, so no port is chosen twice. bin is the
// client on that port, which host::module cannot name; from yields each client's address.
func rsyncDaemon(t *testing.T, secrets string) (bin string, from <-chan string) {
	t.Helper()
	rsync, err := exec.LookPath("rsync")
	if err != nil {
		t.Skip("rsync is not installed: no daemon to sign in to")
	}
	dir := t.TempDir()
	conf := fmt.Sprintf("use chroot = no\nlog file = %[1]s/log\n"+
		"[feeds]\npath = %[1]s\nauth users = *\nsecrets file = %[1]s/secrets\n[open]\npath = %[1]s\n", dir)
	if os.Geteuid() == 0 {
		conf = "uid = 0\ngid = 0\n" + conf // not nobody, who cannot read the test's folder
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"list.txt": "192.0.2.1\n", "secrets": secrets, "conf": conf,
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
	bin, _ := rsyncDaemon(t, "bob:s3cret pw\na@b:at\nc[d:bracket\n-x:-dash\nü:pä:ss/w@rd\n")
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
				if !c.ok && res.Reason != "rsync exit 5" { // and none of what the daemon said
					t.Errorf("reason %q, want rsync's exit code for a refused login alone", res.Reason)
				}
			})
		}
	}
}

// recordingRsync is a stand-in that records its arguments, its standard input and the login of its environment, and
// writes "r\n" to its destination.
func recordingRsync(t *testing.T) (bin string, recorded func(name string) string) {
	t.Helper()
	dir := t.TempDir()
	bin = filepath.Join(dir, "rsync")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" >'%[1]s/args'
cat >'%[1]s/stdin'
printf '%%s' "${USER}" >'%[1]s/user'
printf '%%s' "${RSYNC_PASSWORD-unset}" >'%[1]s/env'
eval "dst=\${$#}"
echo r >"${dst}"
`, dir)
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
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
				bin, recorded := recordingRsync(t)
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

// A line break ends the password rsync reads and the line the user is sent in; a NUL ends an environment variable.
func TestAnRsyncLoginWithALineBreakIsRefused(t *testing.T) {
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b"} {
		for _, req := range []feedfetch.Request{{Username: bad, Password: "s3cret"}, {Username: "bob", Password: bad}} {
			bin, recorded := recordingRsync(t)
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
// remote shell's; after ? or # rsync still reads an @ as the end of a user, and a : as the end of the host,
// so a bare IPv6 address is a remote shell's too.
func TestAnRsyncURLWithALoginInItIsNoSource(t *testing.T) {
	for _, filter := range []bool{true, false} {
		urls := []string{"rsync://bob@feed.example/m/l", " rsync://bob:s3cret@feed.example/m/l", "rsync://feed.example?@evil.example/m/l", "rsync://feed.example#@evil.example/m/l",
			"rsync://feed.example?q/m/l", "rsync://feed.example#f/m/l"}
		if !filter { // with it the address is pinned, in brackets
			urls = append(urls, "rsync://2606:4700::1111:873/m/l", "rsync://2606:4700::1111/m/l")
		}
		for _, url := range urls {
			bin, recorded := recordingRsync(t)
			f, feed := quickFetcher(t)
			f.RsyncBin, f.NoFilter = bin, !filter
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: url, Rsync: true, Timeout: 30 * time.Second})
			if res.Reason != "feed rsync URL holds a login, ?, # or an IPv6 address" || recorded("args") != "<none>" {
				t.Errorf("%q, filter %t: %+v, rsync arguments %q, want it refused by name before rsync starts", url, filter, res, recorded("args"))
			}
		}
	}
}

func TestAPinnedIPv6AddressReachesRsyncInBrackets(t *testing.T) {
	bin, recorded := recordingRsync(t)
	f, feed := quickFetcher(t)
	f.RsyncBin = bin
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "rsync://2606:4700::1111:873/m/l", Rsync: true, Timeout: 30 * time.Second})
	if args := recorded("args"); !strings.Contains(args, "rsync://[2606:4700::1111]:873/m/l\n") {
		t.Fatalf("%+v, rsync arguments %q, want the address in brackets", res, args)
	}
}

// rsync reads 511 bytes of a password and drops the rest, so a longer one would never sign in.
func TestAnRsyncPasswordIsHeldToWhatRsyncReads(t *testing.T) {
	longest := strings.Repeat("p", 511)
	bin, _ := rsyncDaemon(t, "bob:"+longest+"\n")
	f, feed := quickFetcher(t)
	f.RsyncBin = bin
	req := feedfetch.Request{URL: "rsync://feed.example/feeds/list.txt", Rsync: true, Username: "bob", Password: longest, Timeout: 30 * time.Second}
	if res := f.Ingest(context.Background(), feed, req); !res.OK {
		t.Fatalf("a password of 511 bytes: %+v, want it to sign in", res)
	}
	req.Password += "p"
	stand, recorded := recordingRsync(t)
	f.RsyncBin = stand
	if res := f.Ingest(context.Background(), feed, req); res.Reason != "rsync password is longer than 511 bytes" || recorded("args") != "<none>" {
		t.Fatalf("a password of 512 bytes: %+v, rsync arguments %q, want a refusal before rsync starts", res, recorded("args"))
	}
}

// rsync signs in as the user it runs as when the feed names none.
func TestAnRsyncPasswordWithoutAUserSignsIn(t *testing.T) {
	t.Setenv("USER", "coreuser")
	bin, _ := rsyncDaemon(t, "coreuser:s3cret\n")
	f, feed := quickFetcher(t)
	f.RsyncBin = bin
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "rsync://feed.example/feeds/list.txt", Rsync: true, Password: "s3cret", Timeout: 30 * time.Second})
	if !res.OK || published(t, feed) != "192.0.2.1\n" {
		t.Fatalf("%+v, published %q, want the list", res, published(t, feed))
	}
}
