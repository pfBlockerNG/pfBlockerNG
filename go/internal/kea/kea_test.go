package kea

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// Scenario (#4298, #4538): Kea's leases come from its control socket; without it, from its lease file, the latest row of an
// address and only active, unexpired ones that name a host. Each carries its own expiry: the socket's cltt + valid-lft, the
// file's expire.
func TestKeaLeasesComeFromItsSocketElseItsLeaseFile(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "kea4.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		if string(buf[:n]) != `{"command":"lease4-get-all"}` {
			return
		}
		_, _ = c.Write([]byte(`{"result":0,"arguments":{"leases":[{"ip-address":"192.168.1.50","hostname":"laptop","state":0,"cltt":2000000000,"valid-lft":7200},` +
			`{"ip-address":"192.168.1.51","hostname":"declined","state":1},{"ip-address":"192.168.1.52","hostname":"","state":0}]}}`))
	}()
	file6 := filepath.Join(dir, "dhcp6.leases")
	now := time.Unix(2_000_000_000, 0)
	csv := "address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state\n" +
		"fd00::50,01,3600,2000003600,1,3600,0,1,128,0,0,phone,,0\n" +
		"fd00::51,01,3600,1999999999,1,3600,0,1,128,0,0,expired,,0\n" +
		"fd00::52,01,3600,2000003600,1,3600,0,1,128,0,0,old,,0\n" +
		"fd00::52,01,3600,2000003600,1,3600,0,1,128,0,0,,,0\n"
	if err := os.WriteFile(file6, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v4 := Family{Socket: sock}.Section(ctx)
	v6 := Family{V6: true, Socket: filepath.Join(dir, "absent.sock"), File: file6, Now: func() time.Time { return now }}.Section(ctx)
	want4 := platform.Leases{Section: platform.Section{State: platform.Loaded}, Leases: []platform.Lease{{Hostname: "laptop", Address: "192.168.1.50", Expires: 2000007200}}}
	want6 := platform.Leases{Section: platform.Section{State: platform.Loaded}, Leases: []platform.Lease{{Hostname: "phone", Address: "fd00::50", Expires: 2000003600}}}
	if !reflect.DeepEqual(v4, want4) || !reflect.DeepEqual(v6, want6) {
		t.Errorf("leases v4 %+v, v6 %+v; want %+v and %+v", v4, v6, want4, want6)
	}
}

// Scenario (#4448): each address family is its own section. A family with no socket and no file is absent; one whose socket
// cannot be read and has no lease file is failed, with a reason that names no path; a lease file that does not exist yet holds no leases.
func TestEachFamilyReportsItsOwnState(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if got := (Family{}).Section(ctx); got.State != platform.Absent || got.Leases != nil {
		t.Errorf("no socket and no file = %+v, want absent", got)
	}
	got := Family{V6: true, Socket: filepath.Join(dir, "absent.sock")}.Section(ctx)
	if got.State != platform.Failed || !strings.HasPrefix(got.Reason, "the control socket: dial: ") || strings.Contains(got.Reason, dir) || got.Leases != nil {
		t.Errorf("a socket that cannot be reached = %+v, want failed with a reason that names no path", got)
	}
	got = Family{File: filepath.Join(dir, "dhcp4.leases")}.Section(ctx)
	if got.State != platform.Loaded || got.Leases == nil || len(got.Leases) != 0 {
		t.Errorf("a lease file not written yet = %+v, want loaded with no leases", got)
	}
}

// Scenario (#4448): a Kea that answers an error fails its family with a reason that leaves Kea's text out: that text may name a
// path, which the platform document never carries.
func TestAKeaErrorFailsItsFamilyWithoutKeasText(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "kea4.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Read(make([]byte, 256))
		_, _ = c.Write([]byte(`{"result":1,"text":"unable to open /var/db/kea/dhcp4.leases"}`))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got := Family{Socket: sock}.Section(ctx)
	if got.State != platform.Failed || !strings.Contains(got.Reason, "kea lease4-get-all answered result 1") ||
		strings.Contains(got.Reason, "/var/db") {
		t.Errorf("a Kea error = %+v, want failed with a reason that names no path", got)
	}
}

// Scenario (#4538): without a control socket, Kea's leases are read from every lease file Kea itself loads, so its lease file
// cleanup drops no lease that is still valid. The cleanup renames the live file to .1 and starts a new one holding only its
// header; it merges .2 and .1 into .completed, which then becomes .2. A later row of an address replaces an earlier one: a
// release (an expired row) in the live file ends a lease the snapshot still holds. A .completed file stands in for .2 and .1.
func TestKeasLeaseFileCleanupDropsNoValidLease(t *testing.T) {
	const head = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state\n"
	row := func(addr, host string, expire int) string {
		return addr + ",00:11:22:33:44:55,,3600," + strconv.Itoa(expire) + ",1,0,0," + host + ",0\n"
	}
	lease := func(host, addr string, expires int64) platform.Lease {
		return platform.Lease{Hostname: host, Address: addr, Expires: expires}
	}
	now := time.Unix(2_000_000_000, 0)
	cases := []struct {
		name  string
		files map[string]string // suffix: content
		want  []platform.Lease
	}{
		{"while the cleanup runs, the live file holds only its header", map[string]string{
			".2": head + row("192.168.1.50", "laptop", 2000003600),
			".1": head + row("192.168.1.51", "tablet", 2000003000),
			"":   head,
		}, []platform.Lease{lease("laptop", "192.168.1.50", 2000003600), lease("tablet", "192.168.1.51", 2000003000)}},
		{"after the cleanup, the live file holds only the renewals and a release", map[string]string{
			".2": head + row("192.168.1.50", "laptop", 2000003600) + row("192.168.1.51", "tablet", 2000003000) +
				row("192.168.1.52", "phone", 2000003000),
			"": head + row("192.168.1.51", "tablet", 2000007000) + row("192.168.1.52", "phone", 1999999000),
		}, []platform.Lease{lease("laptop", "192.168.1.50", 2000003600), lease("tablet", "192.168.1.51", 2000007000)}},
		{"a finished cleanup's output stands in for the files it merged", map[string]string{
			".completed": head + row("192.168.1.50", "laptop", 2000003600),
			".2":         head + row("192.168.1.53", "gone", 2000003600),
			".1":         head + row("192.168.1.54", "gone-too", 2000003600),
			"":           head + row("192.168.1.51", "tablet", 2000003000),
		}, []platform.Lease{lease("laptop", "192.168.1.50", 2000003600), lease("tablet", "192.168.1.51", 2000003000)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "dhcp4.leases")
			for suffix, content := range c.files {
				if err := os.WriteFile(file+suffix, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := Family{File: file, Now: func() time.Time { return now }}.Section(context.Background())
			want := platform.Leases{Section: platform.Section{State: platform.Loaded}, Leases: c.want}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("leases = %+v, want %+v", got, want)
			}
		})
	}
}
