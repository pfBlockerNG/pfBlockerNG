package feedparse

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// fuzzIP requires that entry is an address or a network, of IPv6 or not. Two forms that pfSense's own checks take are left to
// update/apply (member.go): it reads a prefix length with zeros before it, and refuses an address with a zone.
func fuzzIP(t *testing.T, input, entry string, v6 bool) {
	t.Helper()
	addr, length, network := strings.Cut(entry, "/")
	addr, _, _ = strings.Cut(addr, "%")
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Is6() != v6 {
		t.Fatalf("%q gave the entry %q, which is no address of its list's family", input, entry)
	}
	if bits, err := strconv.ParseUint(length, 10, 8); network && (err != nil || int(bits) > a.BitLen()) {
		t.Fatalf("%q gave the entry %q, which is no network", input, entry)
	}
}

// Whatever a feed holds, each staged row is one line of JSON with a domain or a rule, and each address it gives is one, in its
// family's list, no spelling twice.
func FuzzDNSBLFeed(f *testing.F) {
	for _, feed := range []string{
		"0.0.0.0 ads.example\n# a comment\n192.0.2.1\n2001:db8::1\nhttps://a.example/x?y\n", "||ads.example^$important\n@@||ok.example^\n/ads[0-9]/\n",
		"local-zone: \"ads.example\" static\naddress=/ads.example/0.0.0.0\n", "b\xfccher.example\nb\u00fccher.example\r\n\x00\n", "http://3221225985/\n192.0.2.0/24\n", "8.8.8.8\n8.8.8.8\n", "::%\n2001:db8::1%\n", "+001:db8::\n2001:db8::1.2.3.04\n",
	} {
		for flags := range byte(16) {
			f.Add([]byte(feed), flags)
		}
	}
	f.Fuzz(func(t *testing.T, feed []byte, flags byte) {
		cfg := DNSBLConfig{DNSBLIP: flags&1 != 0, Custom: flags&2 != 0, ReservedFilter: flags&4 != 0, ABPFeed: flags&8 != 0}
		var out bytes.Buffer
		got, err := ParseDNSBLFeed(bytes.NewReader(feed), cfg, &out, Sink{})
		if err != nil {
			t.Fatalf("%q: %v", feed, err)
		}
		rows := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if out.Len() == 0 {
			rows = nil
		}
		if len(rows) != got.Rows {
			t.Fatalf("%q gave %d rows, and %d lines", feed, got.Rows, len(rows))
		}
		for _, row := range rows {
			if !json.Valid([]byte(row)) {
				t.Fatalf("%q gave the row %q", feed, row)
			}
		}
		for i, ips := range [][]string{got.IP4, got.IP6} {
			seen := map[string]bool{}
			for _, ip := range ips {
				if i == 1 && !strings.Contains(ip, "/") { // stays as written, also in a spelling such as "+1::" that update/apply refuses
					if !isIPAddrV6(ip) || strings.Contains(ip, "\n") {
						t.Fatalf("%q gave the entry %q, which pfSense does not take as an IPv6 address", feed, ip)
					}
				} else {
					fuzzIP(t, string(feed), ip, i == 1)
				}
				if seen[ip] {
					t.Fatalf("%q gave %s twice", feed, ip)
				}
				seen[ip] = true
			}
		}
	})
}

// Whatever a line holds, each entry it gives to a firewall table is an address or a network of the table's family.
func FuzzIPLine(f *testing.F) {
	for _, line := range []string{"192.0.2.1\n", "192.0.2.0/24 # x", "8.8.8.0/33", "192.0.2.1-192.0.2.9", "2001:db8::/32", "::ffff:192.0.2.1", "10.0.0.1", "1.2.3.4,5.6.7.8", "a 0x7f.1 b", ""} {
		for flags := range byte(32) {
			f.Add(line, flags)
		}
	}
	f.Fuzz(func(t *testing.T, line string, flags byte) {
		cfg := IPConfig{VType: "_v4", PFType: "auto", FloorV4: "Disabled", FloorV6: "Disabled", Custom: flags&4 != 0, Resolved: flags&12 == 12, ReservedFilter: flags&16 != 0}
		if flags&1 != 0 {
			cfg.VType = "_v6"
		}
		if flags&2 != 0 {
			cfg.PFType = "regex"
		}
		for _, entry := range ParseIPLine(line, cfg).Entries {
			fuzzIP(t, line, entry, flags&1 != 0)
		}
	})
}
