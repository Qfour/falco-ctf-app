package publicface

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// scheduleLog runs loadSchedule with a JSON logger that drops the time, so the
// log holds nothing a value could be mistaken for.
func scheduleLog(starts, ends string) (Schedule, string) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}))
	return loadSchedule(logger, starts, ends), buf.String()
}

// V11, the drawing: each end in its own offset; the end is HH:MM alone only when
// both offsets are the same and the local dates in that offset are the same.
func TestSchedule_V11_Drawing(t *testing.T) {
	cases := []struct {
		name, starts, ends string
		want               Schedule
	}{
		{"both empty: no schedule", "", "", Schedule{}},
		{"same offset, same day", "2026-12-01T10:00:00+09:00", "2026-12-01T18:00:00+09:00",
			Schedule{"2026年12月1日 10:00 (UTC+09:00)", "18:00"}},
		{"same offset, same local day across a UTC day", "2026-12-01T08:00:00+09:00", "2026-12-01T10:00:00+09:00",
			Schedule{"2026年12月1日 08:00 (UTC+09:00)", "10:00"}},
		{"same offset, the day changes", "2026-12-01T22:00:00+09:00", "2026-12-02T02:30:00+09:00",
			Schedule{"2026年12月1日 22:00 (UTC+09:00)", "2026年12月2日 02:30 (UTC+09:00)"}},
		{"a negative offset", "2027-03-05T09:05:00-05:00", "2027-03-05T17:45:00-05:00",
			Schedule{"2027年3月5日 09:05 (UTC-05:00)", "17:45"}},
		{"an offset with minutes", "2027-10-09T09:00:00+05:30", "2027-10-10T09:00:00+05:30",
			Schedule{"2027年10月9日 09:00 (UTC+05:30)", "2027年10月10日 09:00 (UTC+05:30)"}},
		{"the widest offsets, +23:59 and -23:59", "2027-01-01T00:00:00+23:59", "2027-01-01T00:00:00-23:59",
			Schedule{"2027年1月1日 00:00 (UTC+23:59)", "2027年1月1日 00:00 (UTC-23:59)"}},
		{"Z is the offset +00:00", "2027-01-01T00:00:00Z", "2027-01-01T08:00:00+00:00",
			Schedule{"2027年1月1日 00:00 (UTC+00:00)", "08:00"}},
		{"different offsets on the same local day: both in full", "2026-12-01T10:00:00+09:00", "2026-12-01T18:00:00+05:30",
			Schedule{"2026年12月1日 10:00 (UTC+09:00)", "2026年12月1日 18:00 (UTC+05:30)"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, log := scheduleLog(c.starts, c.ends)
			if got != c.want {
				t.Errorf("schedule = %#v, want %#v", got, c.want)
			}
			if got.Shown() != (c.starts != "") {
				t.Errorf("Shown() = %v for %q / %q", got.Shown(), c.starts, c.ends)
			}
			if log != "" {
				t.Errorf("a valid schedule logged: %s", log)
			}
		})
	}
}

// V11, fail-soft: every schedule that is not valid gives no schedule line and one
// ERROR `public event schedule invalid` whose log holds neither value.
func TestSchedule_V11_InvalidIsFailSoft(t *testing.T) {
	const s, e = "2026-12-01T10:00:00+09:00", "2026-12-01T18:00:00+09:00"
	cases := []struct{ name, starts, ends string }{
		{"the start alone", s, ""},
		{"the end alone", "", e},
		{"no offset", "2026-12-01T10:00:00", e},
		{"non-zero seconds", s, "2026-12-01T18:00:30+09:00"},
		{"fractional seconds", "2026-12-01T10:00:00.000+09:00", e},
		{"-00:00 is an unknown offset", s, "2026-12-01T18:00:00-00:00"},
		{"start = end", s, s},
		{"start = end as instants in different offsets", s, "2026-12-01T01:00:00Z"},
		{"start > end", e, s},
		{"start > end as instants though the local times are not", "2026-12-01T10:00:00+00:00", e},
		{"not a time", "tomorrow", e},
		{"a date alone", "2026-12-01", e},
		{"a space for T", "2026-12-01 10:00:00+09:00", e},
		{"a lower-case t", "2026-12-01t10:00:00+09:00", e},
		{"a leading space", " " + s, e},
		{"month 13", "2026-13-01T10:00:00+09:00", e},
		{"hour 24", s, "2026-12-01T24:00:00+09:00"},
		// The grammar is checked by byte position, not only by length and time.Parse.
		{"zero fractional seconds of the offset's length", "2026-12-01T10:00:00.0000Z", e},
		{"an offset hour of 24", s, "2026-12-01T18:00:00+24:00"},
		{"an offset minute of 60", s, "2026-12-01T18:00:00+09:60"},
		{"a lower-case z", "2026-12-01T10:00:00z", "2026-12-01T18:00:00z"},
		{"a lower-case t with Z", "2026-12-01t10:00:00Z", "2026-12-01T18:00:00Z"},
		{"a sign other than + or -", s, "2026-12-01T18:00:00*09:00"},
		{"a non-digit in the offset", s, "2026-12-01T18:00:00+0a:00"},
		{"a comma for the offset's colon", s, "2026-12-01T18:00:00+09,00"},
		{"a slash for a date dash", "2026/12-01T10:00:00+09:00", e},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, log := scheduleLog(c.starts, c.ends)
			if got != (Schedule{}) || got.Shown() {
				t.Errorf("an invalid schedule was taken: %#v", got)
			}
			lines := strings.Split(strings.TrimSpace(log), "\n")
			if len(lines) != 1 || !strings.Contains(lines[0], `"level":"ERROR"`) || !strings.Contains(lines[0], `"msg":"public event schedule invalid"`) {
				t.Fatalf("want one ERROR `public event schedule invalid`, log:\n%s", log)
			}
			for _, v := range []string{c.starts, c.ends} {
				if v = strings.TrimSpace(v); v == "" {
					continue
				}
				if strings.Contains(log, v) || (len(v) >= 10 && strings.Contains(log, v[:10])) {
					t.Errorf("the log holds the value %q: %s", v, log)
				}
			}
		})
	}
}
