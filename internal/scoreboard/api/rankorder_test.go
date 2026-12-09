package api

import "testing"

// TestNaturalSeatCompare (ADR-0058 D1-4): runs of digits compare as numbers, the
// rest as text, and the order is total (seats equal that way fall back to the text).
func TestNaturalSeatCompare(t *testing.T) {
	for _, c := range [][2]string{ // each pair: c[0] before c[1]
		{"user2", "user10"},
		{"user9", "user10"},
		{"user1", "user1-b"},
		{"user01", "user1"}, // the same number: the text decides
		{"user1", "user002"},
		{"team2-user10", "team10-user2"},
		{"9", "10"},
		{"a", "b"},
		{"user10", "usera"},
	} {
		if naturalSeatCompare(c[0], c[1]) >= 0 || naturalSeatCompare(c[1], c[0]) <= 0 {
			t.Errorf("%q must be before %q", c[0], c[1])
		}
	}
	if naturalSeatCompare("user10", "user10") != 0 {
		t.Error("a seat must equal itself")
	}
}
