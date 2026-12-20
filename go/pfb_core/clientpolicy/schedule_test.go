package clientpolicy

import (
	"testing"
	"time"
	_ "time/tzdata" // the zones do not depend on the host's zoneinfo
)

func zone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// at is a time with its offset, "2006-01-02 15:04 -0700", so that a repeated hour has one meaning.
func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse("2006-01-02 15:04 -0700", s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// The expectations follow pfSense's filter_get_time_based_rule_status(): each list a range gives must hold the current month, day
// or weekday, and the start of the hours is included while their end is not. Nobody ran pfSense's code for them.
func TestAPlatformSchedule(t *testing.T) {
	for _, c := range []struct {
		why, zone string
		ranges    []PlatformRange
		want      map[string]bool
	}{
		{"weekday hours", "Europe/Amsterdam", []PlatformRange{{Position: "1,2,3,4,5", Hour: "9:00-17:00"}}, map[string]bool{
			"2026-12-18 08:59 +0100": false, "2026-12-18 09:00 +0100": true, "2026-12-18 16:59 +0100": true,
			"2026-12-18 17:00 +0100": false, "2026-12-19 12:00 +0100": false}},
		{"Sunday is 7", "UTC", []PlatformRange{{Position: "7"}}, map[string]bool{
			"2026-12-19 23:59 +0000": false, "2026-12-20 00:00 +0000": true, "2026-12-20 23:59 +0000": true, "2026-12-21 00:00 +0000": false}},
		{"the lists of months and days combine freely", "UTC", []PlatformRange{{Month: "12,1", Day: "31,1"}}, map[string]bool{
			"2026-12-31 12:00 +0000": true, "2027-01-01 12:00 +0000": true, "2026-12-01 12:00 +0000": true, "2027-02-01 12:00 +0000": false,
			"2026-12-30 12:00 +0000": false}},
		{"a day with a leading zero", "UTC", []PlatformRange{{Month: "2", Day: "05"}}, map[string]bool{
			"2027-02-05 12:00 +0000": true, "2027-02-15 12:00 +0000": false}},
		{"any of two ranges", "UTC", []PlatformRange{{Hour: "8:00-9:00"}, {Hour: "20:00-23:59"}}, map[string]bool{
			"2026-12-18 08:30 +0000": true, "2026-12-18 12:00 +0000": false, "2026-12-18 23:58 +0000": true, "2026-12-18 23:59 +0000": false}},
		{"an end before its start never matches", "UTC", []PlatformRange{{Hour: "22:00-2:00"}}, map[string]bool{
			"2026-12-18 23:00 +0000": false, "2026-12-18 01:00 +0000": false}},
		{"a range with nothing set always matches", "UTC", []PlatformRange{{}}, map[string]bool{"2026-12-18 03:00 +0000": true}},
		{"no range never matches", "UTC", nil, map[string]bool{"2026-12-18 03:00 +0000": false}},
		{"a skipped hour moves forward", "America/New_York", []PlatformRange{{Hour: "2:15-2:45"}}, map[string]bool{
			"2027-03-14 01:59 -0500": false, "2027-03-14 03:14 -0400": false, "2027-03-14 03:15 -0400": true, "2027-03-14 03:45 -0400": false}},
		{"a repeated hour is its first", "America/New_York", []PlatformRange{{Hour: "1:15-1:45"}}, map[string]bool{
			"2026-11-01 01:15 -0400": true, "2026-11-01 01:45 -0400": false, "2026-11-01 01:15 -0500": false}},
		{"east of Greenwich it is its second", "Europe/Amsterdam", []PlatformRange{{Hour: "2:15-2:45"}}, map[string]bool{
			"2026-10-25 02:15 +0200": false, "2026-10-25 02:15 +0100": true, "2026-10-25 02:45 +0100": false}},
	} {
		s := platformSchedule(c.ranges)
		for when, want := range c.want {
			if got := s.active(at(t, when), zone(t, c.zone)); got != want {
				t.Errorf("%s: at %s active is %v, want %v", c.why, when, got, want)
			}
		}
	}
}

func TestAPlatformRangeThatCannotBeReadNeverMatches(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, r := range []PlatformRange{{Hour: "12:00"}, {Hour: "x-y"}, {Hour: "11:60-13:00"}, {Hour: "11:00-25:00"}, {Hour: "11:00-24:01"},
		{Hour: "-1:00-13:00"}, {Month: "twelve"}, {Day: ","}, {Position: "5;6"}} {
		if platformSchedule([]PlatformRange{r}).active(now, time.UTC) {
			t.Errorf("%+v matches", r)
		}
	}
}
