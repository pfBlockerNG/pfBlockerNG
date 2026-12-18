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

// geoipCSVZip is a GeoLite2 CSV download: members under one dated top folder.
func geoipCSVZip(t *testing.T, members ...zipMember) []byte {
	t.Helper()
	dated := make([]zipMember, len(members))
	for i, m := range members {
		dated[i] = zipMember{"GeoLite2-Country-CSV_20261201/" + m.name, m.data}
	}
	return zipMembers(t, dated...)
}

// geoipArm is one of the two archive rows that publish into the GeoIP share.
type geoipArm struct {
	name    string
	mime    string
	target  string // the row's file, relative to the share; "" is the share itself
	archive func(*testing.T, ...zipMember) []byte
	genuine []zipMember // the members MaxMind ships in it
}

func geoipArms() []geoipArm {
	return []geoipArm{
		{"database tar.gz", mimeGzip, "GeoLite2-Country.mmdb", geoipTarGz, []zipMember{
			{"COPYRIGHT.txt", []byte("c\n")}, {"LICENSE.txt", []byte("l\n")}, {"GeoLite2-Country.mmdb", []byte(mmdbBody)},
		}},
		{"CSV zip", mimeZip, "", geoipCSVZip, []zipMember{
			{"COPYRIGHT.txt", []byte("c\n")}, {"LICENSE.txt", []byte("l\n")},
			{"GeoLite2-Country-Blocks-IPv4.csv", []byte("network\n")}, {"GeoLite2-Country-Blocks-IPv6.csv", []byte("network\n")},
			{"GeoLite2-Country-Locations-de.csv", []byte("de\n")}, {"GeoLite2-Country-Locations-en.csv", []byte("en\n")},
			{"GeoLite2-Country-Locations-es.csv", []byte("es\n")}, {"GeoLite2-Country-Locations-fr.csv", []byte("fr\n")},
			{"GeoLite2-Country-Locations-ja.csv", []byte("ja\n")}, {"GeoLite2-Country-Locations-pt-BR.csv", []byte("pt\n")},
			{"GeoLite2-Country-Locations-ru.csv", []byte("ru\n")}, {"GeoLite2-Country-Locations-zh-CN.csv", []byte("zh\n")},
		}},
	}
}

// publish runs the arm's publication of an archive holding members into share.
func (a geoipArm) publish(t *testing.T, share string, members ...zipMember) Result {
	t.Helper()
	raw := filepath.Join(t.TempDir(), "download.raw")
	if err := os.WriteFile(raw, a.archive(t, members...), 0o644); err != nil {
		t.Fatal(err)
	}
	return (&Fetcher{}).publishGeoIP(context.Background(), a.mime, raw, share, filepath.Join(share, a.target))
}

// Scenario: a MaxMind archive holds a member under a name MaxMind does not ship.
//
//	Given a share holding IPinfo's asn.csv
//	When  either GeoIP archive row publishes an archive with MaxMind's members plus one foreign plain file
//	Then  the whole publication is refused at the member stage, naming that member, and the share keeps IPinfo's
//	      file and gains nothing.
func TestAGeoIPArchiveMemberUnderAForeignNameRefusesThePublication(t *testing.T) {
	for _, arm := range geoipArms() {
		for _, foreign := range []string{
			"asn.csv",                           // IPinfo's ASN table
			"asn.mmdb",                          // IPinfo's ASN database
			"asn.csv.gz.raw",                    // another download's scratch file
			"asn.csv.gz.md5.raw",                // another download's change-check body
			"GeoLite2-City.mmdb",                // a database MaxMind ships in another archive
			"GeoLite2-Country-Locations-xx.csv", // a locale MaxMind does not ship
		} {
			t.Run(arm.name+"/"+foreign, func(t *testing.T) {
				share := t.TempDir()
				if err := os.WriteFile(filepath.Join(share, "asn.csv"), []byte("ipinfo\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				extra := []byte("extra\n")
				if filepath.Ext(foreign) == ".mmdb" { // a real database body, so only its name can refuse it
					extra = []byte(mmdbBody)
				}
				members := append(append([]zipMember{}, arm.genuine...), zipMember{foreign, extra})

				res := arm.publish(t, share, members...)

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
}

// Scenario: a MaxMind archive holds a folder member, under a MaxMind name or under another download's scratch path.
//
//	Given an empty share
//	When  either GeoIP archive row publishes an archive with MaxMind's members plus that folder
//	Then  the whole publication is refused at the member stage, naming the folder, and nothing reaches the share.
func TestAGeoIPArchiveFolderMemberRefusesThePublication(t *testing.T) {
	for _, arm := range geoipArms() {
		for _, folder := range []string{"LICENSE.txt", "asn.csv.gz.raw"} {
			t.Run(arm.name+"/"+folder, func(t *testing.T) {
				share := t.TempDir()
				var members []zipMember
				for _, m := range arm.genuine {
					if m.name != folder { // a folder named LICENSE.txt stands in for MaxMind's file
						members = append(members, m)
					}
				}
				members = append(members, zipMember{folder + "/", nil}, zipMember{folder + "/keep", []byte("x\n")})

				res := arm.publish(t, share, members...)

				if res.OK || res.Stage != "member" || res.Reason != "foreign_member" || res.Detected != folder {
					t.Errorf("(ok, stage, reason, detected) = (%v, %q, %q, %q), want (false, \"member\", \"foreign_member\", %q)",
						res.OK, res.Stage, res.Reason, res.Detected, folder)
				}
				assertShare(t, share)
			})
		}
	}
}

// Scenario: real MaxMind archives publish.
//
//	Given an empty share
//	When  either GeoIP archive row publishes the members MaxMind ships (as fetched on 2026-12-01, with no README.txt),
//	      or the same members plus README.txt
//	Then  the publication succeeds and every member reads back from the share.
func TestEveryMemberMaxMindShipsIsPublished(t *testing.T) {
	for _, arm := range geoipArms() {
		for _, readme := range []bool{false, true} {
			name := arm.name + "/as shipped"
			members := append([]zipMember{}, arm.genuine...)
			if readme {
				name = arm.name + "/with README.txt"
				members = append(members, zipMember{"README.txt", []byte("r\n")})
			}
			t.Run(name, func(t *testing.T) {
				share := t.TempDir()

				res := arm.publish(t, share, members...)

				if !res.OK {
					t.Fatalf("publication of MaxMind's own members refused: %+v", res)
				}
				for _, m := range members {
					assertEntry(t, share, m.name, string(m.data))
				}
			})
		}
	}
}

// Scenario: an archive holds a MaxMind name that belongs to the other download.
//
//	Given a share
//	When  the database archive holds a Blocks or Locations CSV, or the CSV archive holds the database
//	Then  the publication is refused at the member stage, as a foreign member, and nothing reaches the share
//	      (a CSV from the database archive would replace the live CSV, and the next CSV refresh would leave a
//	      dangling link).
func TestAGeoIPArchiveMemberFromTheOtherDownloadRefusesThePublication(t *testing.T) {
	arms := geoipArms()
	cases := []struct {
		arm    geoipArm
		member zipMember
	}{
		{arms[0], zipMember{"GeoLite2-Country-Blocks-IPv4.csv", []byte("network\n")}},
		{arms[0], zipMember{"GeoLite2-Country-Blocks-IPv6.csv", []byte("network\n")}},
		{arms[0], zipMember{"GeoLite2-Country-Locations-en.csv", []byte("en\n")}},
		{arms[1], zipMember{"GeoLite2-Country.mmdb", []byte(mmdbBody)}},
	}
	for _, c := range cases {
		t.Run(c.arm.name+"/"+c.member.name, func(t *testing.T) {
			share := t.TempDir()
			members := append(append([]zipMember{}, c.arm.genuine...), c.member)

			res := c.arm.publish(t, share, members...)

			if res.OK || res.Stage != "member" || res.Reason != "foreign_member" || res.Detected != c.member.name {
				t.Errorf("(ok, stage, reason, detected) = (%v, %q, %q, %q), want (false, \"member\", \"foreign_member\", %q)",
					res.OK, res.Stage, res.Reason, res.Detected, c.member.name)
			}
			assertShare(t, share)
		})
	}
}

// Scenario: a refused member's name carries a line break and an escape sequence.
//
//	When  the refusal names that member
//	Then  the detail is one line with no raw control byte.
func TestAForeignMemberNameIsLoggedAsOneLine(t *testing.T) {
	share := t.TempDir()
	arm := geoipArms()[0]
	name := "odd\nstage=ok reason=fine\x1b[2J" + strings.Repeat("x", 200)

	res := arm.publish(t, share, append(append([]zipMember{}, arm.genuine...), zipMember{name, []byte("x\n")})...)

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
