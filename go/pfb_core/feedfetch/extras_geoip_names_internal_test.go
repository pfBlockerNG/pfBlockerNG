package feedfetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mmdbBody is a body with the MaxMind DB marker, which a published .mmdb must carry.
const mmdbBody = "\x00COUNTRY-MMDB\x00\xab\xcd\xefMaxMind.com"

// geoipTarGz is a GeoLite2 database download: members under one dated top folder, which the publication strips. A name
// ending in "/" is a folder member.
func geoipTarGz(t *testing.T, members ...zipMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, m := range members {
		h := &tar.Header{Name: "GeoLite2-Country_20261201/" + m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: tar.TypeReg}
		if m.name[len(m.name)-1] == '/' {
			h.Typeflag, h.Mode, h.Size = tar.TypeDir, 0o755, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// maxMindMembersShipped are the members MaxMind ships in the archive of the country database.
var maxMindMembersShipped = []zipMember{
	{"COPYRIGHT.txt", []byte("c\n")}, {"LICENSE.txt", []byte("l\n")}, {"GeoLite2-Country.mmdb", []byte(mmdbBody)},
}

// publishGeoIPArchive publishes an archive of members into share.
func publishGeoIPArchive(t *testing.T, share string, members ...zipMember) Result {
	t.Helper()
	raw := filepath.Join(t.TempDir(), "download.raw")
	if err := os.WriteFile(raw, geoipTarGz(t, members...), 0o644); err != nil {
		t.Fatal(err)
	}
	return (&Fetcher{}).publishGeoIP(context.Background(), mimeGzip, raw, share, filepath.Join(share, "GeoLite2-Country.mmdb"))
}

// Scenario: a MaxMind archive holds a member under a name MaxMind does not ship.
//
//	Given a share holding IPinfo's asn.csv
//	When  the country database's row publishes an archive with MaxMind's members plus one foreign plain file
//	Then  the whole publication is refused at the member stage, naming that member, and the share keeps IPinfo's
//	      file and gains nothing.
func TestAGeoIPArchiveMemberUnderAForeignNameRefusesThePublication(t *testing.T) {
	for _, foreign := range []string{
		"asn.csv",                          // IPinfo's ASN table
		"asn.mmdb",                         // IPinfo's ASN database
		"asn.csv.gz.raw",                   // another download's scratch file
		"asn.csv.gz.md5.raw",               // another download's change-check body
		"GeoLite2-City.mmdb",               // a database MaxMind ships in another archive
		"GeoLite2-Country-Blocks-IPv4.csv", // a file MaxMind ships in another archive
	} {
		t.Run(foreign, func(t *testing.T) {
			share := t.TempDir()
			if err := os.WriteFile(filepath.Join(share, "asn.csv"), []byte("ipinfo\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			extra := []byte("extra\n")
			if filepath.Ext(foreign) == ".mmdb" { // a real database body, so only its name can refuse it
				extra = []byte(mmdbBody)
			}
			members := append(append([]zipMember{}, maxMindMembersShipped...), zipMember{foreign, extra})

			res := publishGeoIPArchive(t, share, members...)

			if res.OK || res.Stage != "member" || res.Reason != "foreign_member" || res.Detected != foreign {
				t.Errorf("(ok, stage, reason, detected) = (%v, %q, %q, %q), want (false, \"member\", \"foreign_member\", %q)",
					res.OK, res.Stage, res.Reason, res.Detected, foreign)
			}
			if got, err := os.ReadFile(filepath.Join(share, "asn.csv")); err != nil || string(got) != "ipinfo\n" {
				t.Errorf("asn.csv = %q (err %v) after the refusal, want IPinfo's \"ipinfo\\n\"", got, err)
			}
			if info, err := os.Lstat(filepath.Join(share, "asn.csv")); err != nil || !info.Mode().IsRegular() {
				t.Errorf("asn.csv is no longer IPinfo's plain file after the refusal (err %v)", err)
			}
			assertShare(t, share, "asn.csv")
		})
	}
}

// Scenario: a MaxMind archive holds a folder member, under a MaxMind name or under another download's scratch path.
//
//	Given an empty share
//	When  the country database's row publishes an archive with MaxMind's members plus that folder
//	Then  the whole publication is refused at the member stage, naming the folder, and nothing reaches the share.
func TestAGeoIPArchiveFolderMemberRefusesThePublication(t *testing.T) {
	for _, folder := range []string{"LICENSE.txt", "asn.csv.gz.raw"} {
		t.Run(folder, func(t *testing.T) {
			share := t.TempDir()
			var members []zipMember
			for _, m := range maxMindMembersShipped {
				if m.name != folder { // a folder named LICENSE.txt stands in for MaxMind's file
					members = append(members, m)
				}
			}
			members = append(members, zipMember{folder + "/", nil}, zipMember{folder + "/keep", []byte("x\n")})

			res := publishGeoIPArchive(t, share, members...)

			if res.OK || res.Stage != "member" || res.Reason != "foreign_member" || res.Detected != folder {
				t.Errorf("(ok, stage, reason, detected) = (%v, %q, %q, %q), want (false, \"member\", \"foreign_member\", %q)",
					res.OK, res.Stage, res.Reason, res.Detected, folder)
			}
			assertShare(t, share)
		})
	}
}

// Scenario: real MaxMind archives publish.
//
//	Given an empty share
//	When  the country database's row publishes the members MaxMind ships (as fetched on 2026-12-01, with no README.txt),
//	      or the same members plus README.txt
//	Then  the publication succeeds and every member reads back from the share.
func TestEveryMemberMaxMindShipsIsPublished(t *testing.T) {
	for _, readme := range []bool{false, true} {
		name := "as shipped"
		members := append([]zipMember{}, maxMindMembersShipped...)
		if readme {
			name = "with README.txt"
			members = append(members, zipMember{"README.txt", []byte("r\n")})
		}
		t.Run(name, func(t *testing.T) {
			share := t.TempDir()

			res := publishGeoIPArchive(t, share, members...)

			if !res.OK {
				t.Fatalf("publication of MaxMind's own members refused: %+v", res)
			}
			for _, m := range members {
				assertEntry(t, share, m.name, string(m.data))
			}
		})
	}
}

// Scenario: a refused member's name carries a line break and an escape sequence.
//
//	When  the refusal names that member
//	Then  the detail is one line with no raw control byte.
func TestAForeignMemberNameIsLoggedAsOneLine(t *testing.T) {
	share := t.TempDir()
	name := "odd\nstage=ok reason=fine\x1b[2J" + strings.Repeat("x", 200)

	res := publishGeoIPArchive(t, share, append(append([]zipMember{}, maxMindMembersShipped...), zipMember{name, []byte("x\n")})...)

	if res.OK || res.Reason != "foreign_member" {
		t.Fatalf("(ok, reason) = (%v, %q), want (false, \"foreign_member\")", res.OK, res.Reason)
	}
	if strings.ContainsAny(res.Detected, "\n\x1b") {
		t.Errorf("detail %q holds a raw control byte", res.Detected)
	}
	if len(res.Detected) == 0 || len(res.Detected) > 128 {
		t.Errorf("detail is %d bytes, want 1..128", len(res.Detected))
	}
}
