package publicface

import (
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Schedule is ADR-0059 D3's event schedule as the public page prints it: Start
// and End are the two ends of the schedule line, each already drawn by D3's
// rule. The zero value is "no schedule", and the page then shows no schedule
// line. The page has no clock (D1), so the line stays after the event ends;
// clearing the values is the platform's.
type Schedule struct{ Start, End string }

// Shown reports whether the page prints a schedule line.
func (s Schedule) Shown() bool { return s.Start != "" }

// The reasons a schedule is not valid. They are fixed strings, so the log that
// carries one never carries a value (D3).
var (
	errScheduleOnlyOne   = errors.New("only one of the two values is set")
	errScheduleSyntax    = errors.New("a value is not RFC 3339 with an offset and zero seconds")
	errScheduleNotBefore = errors.New("the start is not before the end")
)

// loadSchedule is D3's fail-soft: a schedule that is not valid logs one ERROR
// without either value and leaves the page without a schedule line; the
// public mode keeps serving.
func loadSchedule(logger *slog.Logger, starts, ends string) Schedule {
	s, err := parseSchedule(starts, ends)
	if err != nil {
		logger.Error("public event schedule invalid", "reason", err.Error())
		return Schedule{}
	}
	return s
}

// parseSchedule accepts only D3's two valid forms: both empty (no schedule),
// or both RFC 3339 with an offset and zero seconds and the start before the end
// as instants.
func parseSchedule(starts, ends string) (Schedule, error) {
	if starts == "" && ends == "" {
		return Schedule{}, nil
	}
	if starts == "" || ends == "" {
		return Schedule{}, errScheduleOnlyOne
	}
	start, ok1 := parseInstant(starts)
	end, ok2 := parseInstant(ends)
	if !ok1 || !ok2 {
		return Schedule{}, errScheduleSyntax
	}
	if !start.Before(end) {
		return Schedule{}, errScheduleNotBefore
	}
	_, so := start.Zone()
	_, eo := end.Zone()
	sy, sm, sd := start.Date()
	ey, em, ed := end.Date()
	if so == eo && sy == ey && sm == em && sd == ed {
		return Schedule{Start: drawFull(start), End: end.Format("15:04")}, nil
	}
	return Schedule{Start: drawFull(start), End: drawFull(end)}, nil
}

// parseInstant reads YYYY-MM-DDTHH:MM:00 followed by Z or ±hh:mm, and nothing
// else: an upper-case T and Z, no fractional seconds, no non-zero seconds, an
// offset hour 00-23 and minute 00-59, and not -00:00 (RFC 3339 4.3: an unknown
// local offset, which is no offset). The shape is matched byte by byte; then
// time.Parse checks the calendar and the time of day. The time keeps the
// value's own offset, so it is drawn in that offset's local time.
func parseInstant(v string) (time.Time, bool) {
	if !instantShape(v) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil || t.Second() != 0 || t.Nanosecond() != 0 {
		return time.Time{}, false
	}
	return t, true
}

// instantShape matches v against `dddd-dd-ddTdd:dd:00` + (`Z` | `±dd:dd`), where
// d is an ASCII digit, with the offset's hour at most 23 and minute at most 59.
func instantShape(v string) bool {
	const base = "dddd-dd-ddTdd:dd:00"
	switch {
	case len(v) == len(base)+1:
		if v[len(base)] != 'Z' {
			return false
		}
	case len(v) == len(base)+6:
		off := v[len(base):]
		if (off[0] != '+' && off[0] != '-') || !matchShape(off[1:], "dd:dd") ||
			off[1:3] > "23" || off[4:6] > "59" || off == "-00:00" {
			return false
		}
	default:
		return false
	}
	return matchShape(v[:len(base)], base)
}

// matchShape reports whether s has the length of shape and, at each position,
// an ASCII digit where shape has 'd' and the same byte elsewhere.
func matchShape(s, shape string) bool {
	if len(s) != len(shape) {
		return false
	}
	for i := 0; i < len(shape); i++ {
		if shape[i] == 'd' {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		} else if s[i] != shape[i] {
			return false
		}
	}
	return true
}

// drawFull draws t in its own offset as `YYYY年M月D日 HH:MM (UTC±hh:mm)`.
func drawFull(t time.Time) string {
	_, off := t.Zone()
	sign := '+'
	if off < 0 {
		sign, off = '-', -off
	}
	return fmt.Sprintf("%d年%d月%d日 %s (UTC%c%02d:%02d)", t.Year(), int(t.Month()), t.Day(), t.Format("15:04"), sign, off/3600, off%3600/60)
}
