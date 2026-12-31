package clientpolicy

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

const day = 24 * 60 // in minutes

// timeRange is one range of a schedule. A set has bit n for the value n, and 0 allows every value; from and to are minutes of
// the day, to exclusive.
type timeRange struct {
	months, days, weekdays uint32
	from, to               int
}

// schedule is a compiled Schedule. A range whose to is not later than its from never matches, as in pfSense.
type schedule []timeRange

// platformSchedule compiles a pfSense Schedule. A range that cannot be read is left out, so it never matches.
func platformSchedule(ranges []PlatformRange) schedule {
	var s schedule
	for _, r := range ranges {
		months, ok1 := set(r.Month, 12)
		days, ok2 := set(r.Day, 31)
		weekdays, ok3 := set(r.Position, 7)
		c, ok4 := timeRange{months: months, days: days, weekdays: weekdays, to: day}, true
		if r.Hour != "" {
			from, to, _ := strings.Cut(r.Hour, "-")
			c.from, ok4 = minutes(from)
			if ok4 {
				c.to, ok4 = minutes(to)
			}
		}
		if ok1 && ok2 && ok3 && ok4 {
			s = append(s, c)
		}
	}
	return s
}

// set reads a comma-separated list of values from 1 to highest; "" is every value.
func set(list string, highest int) (uint32, bool) {
	if list == "" {
		return 0, true
	}
	var bits uint32
	for item := range strings.SplitSeq(list, ",") {
		n, err := strconv.Atoi(item)
		if err != nil || n < 1 || n > highest {
			return 0, false
		}
		bits |= 1 << n
	}
	return bits, true
}

// minutes reads "H:MM" or "HH:MM", up to 24:00, as minutes of the day.
func minutes(s string) (int, bool) {
	h, m, _ := strings.Cut(s, ":")
	hour, err1 := strconv.ParseUint(h, 10, 8)
	minute, err2 := strconv.ParseUint(m, 10, 8)
	n := int(hour)*60 + int(minute)
	return n, err1 == nil && err2 == nil && len(m) == 2 && minute < 60 && n <= day
}

// instant is when the wall clock of loc shows minute of the date, as PHP's strtotime (and so pfSense) reads it. A time that a clock
// change skips is as much later. One that it repeats is its first west of Greenwich and its second east of it, as PHP tries the
// offset at that time read as UTC. time.Date guarantees none of this.
func instant(year int, month time.Month, date, minute int, loc *time.Location) time.Time {
	wall := time.Date(year, month, date, 0, minute, 0, 0, time.UTC)
	offset := func(t time.Time) time.Duration {
		_, seconds := t.In(loc).Zone()
		return time.Duration(seconds) * time.Second
	}
	first := wall.Add(-offset(wall))
	second := wall.Add(-offset(first))
	if changed, _ := first.In(loc).ZoneBounds(); second.Before(changed) {
		return first
	}
	return second
}

func has(bits uint32, n int) bool { return bits == 0 || bits&(1<<n) != 0 }

// ScheduleActive is whether a Schedule covers now on the wall clock of loc, as the policies that name it take it. Andaru's
// firewall rules ask it too (#6756), so that they switch when the policies do.
func ScheduleActive(ranges []PlatformRange, now time.Time, loc *time.Location) bool {
	return platformSchedule(ranges).active(now, loc)
}

// active is whether the schedule covers now.
func (s schedule) active(now time.Time, loc *time.Location) bool {
	now = now.In(loc)
	y, m, d := now.Date()
	weekday := (int(now.Weekday())+6)%7 + 1
	return slices.ContainsFunc(s, func(r timeRange) bool {
		return has(r.months, int(m)) && has(r.days, d) && has(r.weekdays, weekday) &&
			!now.Before(instant(y, m, d, r.from, loc)) && now.Before(instant(y, m, d, r.to, loc))
	})
}
